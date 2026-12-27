//! Single-file copy-on-write embedded state store (`state.db`, backed by `redb`)
//! for daemon-owned metadata: containers, volumes, volume sizes, and user
//! networks.
//!
//! Replacing separate `.json` files with one CoW B-tree file eliminates
//! repeated `.tmp` + `rename()` churn over `.json` files (which macOS
//! anti-ransomware heuristics such as Sophos CryptoGuard can flag as
//! "Ransomware Type 2") and turns container/volume/network updates into
//! incremental key writes rather than full-array JSON rewrites.
//!
//! Legacy upgrades read existing `containers.json`, `volumes.json`,
//! `volume-sizes.json`, and `networks.json` read-only once and commit each
//! table atomically with a `migrated:<kind>` marker, legacy SHA-256
//! fingerprint, and seen legacy ID/name set inside `state.db`, never
//! modifying, renaming, or deleting the legacy `.json` files.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write as _};
use std::ops::Bound;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use redb::backends::FileBackend;
use redb::{
    BackendError, CommitError, Database, DatabaseError, Durability, ReadOnlyDatabase, ReadableDatabase, ReadableTable,
    StorageBackend, StorageError, TableDefinition, TableError, TransactionError,
};
use sha2::{Digest as _, Sha256};

/// File name inside `<state_dir>`.
pub const FILE_NAME: &str = "state.db";

const SCHEMA_VERSION: u64 = 1;

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const META_BYTES: TableDefinition<&str, &[u8]> = TableDefinition::new("meta_bytes");
const CONTAINERS: TableDefinition<&str, &[u8]> = TableDefinition::new("containers");
const VOLUMES: TableDefinition<&str, &[u8]> = TableDefinition::new("volumes");
const VOLUME_SIZES: TableDefinition<&str, u64> = TableDefinition::new("volume_sizes");
const NETWORKS: TableDefinition<&str, &[u8]> = TableDefinition::new("networks");

const KEY_SCHEMA: &str = "schema_version";
pub const KEY_CONTAINERS: &str = "migrated:containers";
pub const KEY_VOLUMES: &str = "migrated:volumes";
pub const KEY_VOLUME_SIZES: &str = "migrated:volume_sizes";
pub const KEY_NETWORKS: &str = "migrated:networks";

const ALL_MIGRATION_KEYS: [&str; 4] = [KEY_CONTAINERS, KEY_VOLUMES, KEY_VOLUME_SIZES, KEY_NETWORKS];

const LEGACY_FILES: [(&str, &str, &str); 4] = [
    (KEY_CONTAINERS, "containers.json", "id"),
    (KEY_VOLUMES, "volumes.json", "name"),
    (KEY_VOLUME_SIZES, "volume-sizes.json", ""),
    (KEY_NETWORKS, "networks.json", "name"),
];

static FILE_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    /// Durable (`Durability::Immediate`) commits made by this thread through
    /// this module, used by save-speed tests to verify hot container status
    /// saves do not fsync inline.
    static SYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub fn syncs_here() -> u64 {
    SYNCS.with(std::cell::Cell::get)
}

fn note_sync() {
    #[cfg(test)]
    SYNCS.with(|n| n.set(n.get() + 1));
}

/// SHA-256 fingerprint of a legacy `.json` file (empty slice if absent).
pub fn legacy_fingerprint_bytes(bytes: Option<&[u8]>) -> Vec<u8> {
    match bytes {
        Some(b) => Sha256::digest(b).to_vec(),
        None => Vec::new(),
    }
}

fn fp_meta_key(migration_key: &str) -> String {
    format!("legacy_sha256:{migration_key}")
}

fn ids_meta_key(migration_key: &str) -> String {
    format!("legacy_ids:{migration_key}")
}

fn encode_legacy_ids(ids: &[String]) -> Vec<u8> {
    let mut unique: Vec<&str> = ids.iter().map(String::as_str).collect();
    unique.sort_unstable();
    unique.dedup();
    serde_json::to_vec(&unique).unwrap_or_else(|_| b"[]".to_vec())
}

fn decode_legacy_ids(bytes: &[u8]) -> HashSet<String> {
    serde_json::from_slice::<Vec<String>>(bytes)
        .unwrap_or_default()
        .into_iter()
        .collect()
}

/// Extracts all seen IDs/names from a legacy JSON array (including salvaged
/// leading records if the file is truncated) for corrupt-recovery snapshots.
fn extract_legacy_ids_from_bytes(bytes: &[u8], field: &str) -> Vec<String> {
    if field.is_empty() {
        return Vec::new();
    }
    let vals: Vec<serde_json::Value> = serde_json::from_slice(bytes)
        .unwrap_or_else(|_| kiri_image::jsonfile::salvage(bytes));
    vals.into_iter()
        .filter_map(|v| v.get(field)?.as_str().map(str::to_owned))
        .collect()
}

/// Outcome of opening `state.db` during daemon boot.
#[derive(Debug)]
pub enum OpenOutcome {
    /// Opened or created normally for read-write access.
    Clean,
    /// `state.db` could not be created (missing in a read-only/full dir) or an
    /// existing clean `state.db` could only be opened read-only. Writes stay
    /// deferred until storage becomes writable.
    #[allow(dead_code)]
    DeferredReadOnly(io::Error),
    /// `state.db` was damaged or truncated: a `0o600` copy was saved at `copy`,
    /// a fresh recovery database was atomically swapped in with all migration
    /// markers and legacy fingerprints/IDs set (so stale legacy `.json` files
    /// are not resurrected), and damage protection must stay active until
    /// `copy` is removed.
    RecoveredCorrupt { copy: PathBuf, error: String },
    /// `state.db` was damaged or truncated and recovery could not finish (for
    /// example, read-only directory or full disk). The damaged `state.db` was
    /// left untouched and saves are blocked until a copy is kept and a fresh
    /// recovery database is swapped in.
    CorruptUnsaved {
        error: String,
        copy_error: String,
        /// Set if the `.corrupt-*` copy was already written, even though
        /// creating the replacement database afterwards failed.
        copy: Option<PathBuf>,
    },
}

/// Persistence level requested for container table writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveDurability {
    /// Non-durable in-memory commit (`Durability::None`), flushed later by
    /// `kiri-sync`. Used for high-frequency container status updates.
    Deferred,
    /// Publishes all modified pages and the new header slot to the OS page
    /// cache (`Durability::Immediate`) while handing off physical `fdatasync`
    /// to `kiri-sync`. Survives immediate `SIGKILL`; at most one header slot
    /// is ever unsynced on disk so power loss always retains a synced prior
    /// slot. Used for container `create` and `remove` when `kiri-sync` is
    /// running.
    PageCache,
    /// Full synchronous `Durability::Immediate` + `fdatasync` before return.
    /// Used when `kiri-sync` is not running and for explicit durability calls.
    Immediate,
}

/// How the caller should wake `kiri-sync` after a container save.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncWake {
    /// Nothing pending for `kiri-sync`.
    None,
    /// A `Durability::None` commit is pending; debounce before syncing.
    Debounced,
    /// A `PageCache` header slot was published; run `fdatasync` right away on
    /// the background syncer so the next lifecycle write does not wait inline.
    Immediate,
}

/// `redb` [`StorageBackend`] wrapper around [`FileBackend`] that lets
/// [`SaveDurability::PageCache`] commits publish all pages and the updated
/// header slot to the OS page cache while handing off the physical `fdatasync`
/// to `kiri-sync`.
///
/// Safety invariants:
/// 1. **Single unsynced slot:** Every `Durability::Immediate` transaction calls
///    [`Self::flush_sync`] before beginning (via [`begin_immediate_write`]), so
///    the current primary header slot is guaranteed on physical disk before
///    `redb` overwrites the secondary slot. At most one header slot is ever
///    unsynced.
/// 2. **File growth and shrink barriers:** Growing the file (`set_len` larger
///    than current length) sets `needs_growth_sync`, forcing the next
///    `sync_data()` to run physically even inside a `DeferSyncGuard` so no
///    header can ever point past durable EOF. Shrinking the file (`set_len`
///    smaller than current length) flushes any unsynced slot first so
///    truncation cannot discard pages referenced by the synced prior slot.
/// 3. **Freed-page write barrier:** `redb` frees superseded pages immediately
///    post-commit. Any [`StorageBackend::write`] while a slot is unsynced
///    (whether during post-commit cleanup, cache eviction during
///    `Durability::None`, or a `Database::close` cleanup commit) flushes the
///    unsynced slot first so reused pages cannot overwrite the synced prior
///    slot before the new slot is durable.
/// 4. **Permanent I/O failure latch:** Any failed physical `sync_data()` sets
///    `io_failed` permanently; every subsequent `write`, `set_len`, `sync_data`
///    and `flush_sync` fails closed with `"Previous I/O error"`, preventing
///    subsequent commits or `Database::close` from overwriting the last good
///    slot after a writeback failure.
/// 5. **Close serialization:** [`StorageBackend::close`] serializes with
///    [`Self::flush_sync`] under `sync_mu` so a late background sync never
///    touches a closed backend.
#[derive(Debug)]
struct DeferredSyncBackend {
    inner: FileBackend,
    defer_sync: AtomicBool,
    needs_growth_sync: AtomicBool,
    written_epoch: AtomicU64,
    synced_epoch: AtomicU64,
    sync_mu: Mutex<()>,
    closed: AtomicBool,
    io_failed: AtomicBool,
    #[cfg(test)]
    fail_next_sync: AtomicBool,
    #[cfg(test)]
    physical_syncs: AtomicU64,
}

impl DeferredSyncBackend {
    fn new(file: File) -> Arc<Self> {
        Arc::new(Self {
            inner: FileBackend::new(file),
            defer_sync: AtomicBool::new(false),
            needs_growth_sync: AtomicBool::new(false),
            written_epoch: AtomicU64::new(0),
            synced_epoch: AtomicU64::new(0),
            sync_mu: Mutex::new(()),
            closed: AtomicBool::new(false),
            io_failed: AtomicBool::new(false),
            #[cfg(test)]
            fail_next_sync: AtomicBool::new(false),
            #[cfg(test)]
            physical_syncs: AtomicU64::new(0),
        })
    }

    fn has_unsynced(&self) -> bool {
        self.written_epoch.load(Ordering::Acquire) != self.synced_epoch.load(Ordering::Acquire)
    }

    fn is_io_failed(&self) -> bool {
        self.io_failed.load(Ordering::Acquire)
    }

    fn check_not_failed(&self) -> Result<(), BackendError> {
        if self.io_failed.load(Ordering::Acquire) {
            return Err(BackendError::Io(io::Error::other(
                "Previous I/O error: state.db sync failed",
            )));
        }
        Ok(())
    }

    /// Caller must hold `self.sync_mu`. Executes a physical `fdatasync`,
    /// latching `io_failed` permanently on failure.
    fn sync_inner_locked(&self) -> Result<(), BackendError> {
        self.check_not_failed()?;
        #[cfg(test)]
        if self.fail_next_sync.swap(false, Ordering::AcqRel) {
            self.io_failed.store(true, Ordering::Release);
            return Err(BackendError::Io(io::Error::other(
                "injected state.db sync failure",
            )));
        }
        let target = self.written_epoch.load(Ordering::Acquire);
        if let Err(e) = self.inner.sync_data() {
            self.io_failed.store(true, Ordering::Release);
            return Err(e);
        }
        self.needs_growth_sync.store(false, Ordering::Release);
        self.synced_epoch.store(target, Ordering::Release);
        #[cfg(test)]
        self.physical_syncs.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn flush_sync_backend(&self) -> Result<bool, BackendError> {
        self.check_not_failed()?;
        if !self.has_unsynced() {
            return Ok(false);
        }
        let _g = self.sync_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.check_not_failed()?;
        if self.closed.load(Ordering::Acquire) {
            return Ok(false);
        }
        let target = self.written_epoch.load(Ordering::Acquire);
        if self.synced_epoch.load(Ordering::Acquire) == target {
            return Ok(false);
        }
        self.sync_inner_locked()?;
        Ok(true)
    }

    fn flush_sync(&self) -> io::Result<bool> {
        self.flush_sync_backend().map_err(backend_err_to_io)
    }
}

struct DeferSyncGuard<'a>(&'a DeferredSyncBackend);

impl<'a> DeferSyncGuard<'a> {
    fn new(backend: &'a DeferredSyncBackend) -> Self {
        backend.defer_sync.store(true, Ordering::Release);
        Self(backend)
    }
}

impl Drop for DeferSyncGuard<'_> {
    fn drop(&mut self) {
        self.0.defer_sync.store(false, Ordering::Release);
    }
}

#[derive(Debug)]
struct SharedBackend(Arc<DeferredSyncBackend>);

impl StorageBackend for SharedBackend {
    fn len(&self) -> Result<u64, BackendError> {
        self.0.inner.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0.inner.read(offset, out)
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.0.check_not_failed()?;
        let cur_len = self.0.inner.len()?;
        if len < cur_len && self.0.has_unsynced() {
            self.0.flush_sync_backend()?;
        }
        self.0.inner.set_len(len)?;
        if len > cur_len {
            self.0.needs_growth_sync.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        self.0.check_not_failed()?;
        let deferring = self.0.defer_sync.load(Ordering::Acquire);
        if deferring && !self.0.needs_growth_sync.load(Ordering::Acquire) {
            self.0.written_epoch.fetch_add(1, Ordering::AcqRel);
            return Ok(());
        }
        let _g = self.0.sync_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.0.sync_inner_locked()
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.0.check_not_failed()?;
        if self.0.has_unsynced() {
            self.0.flush_sync_backend()?;
        }
        self.0.inner.write(offset, data)
    }

    fn close(&self) -> Result<(), BackendError> {
        let _g = self.0.sync_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.0.closed.store(true, Ordering::Release);
        self.0.inner.close()
    }

    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.0.inner.try_lock_range(start, end)
    }

    fn try_lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.0.inner.try_lock_shared_range(start, end)
    }

    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.0.inner.lock_range(start, end)
    }

    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.0.inner.lock_shared_range(start, end)
    }

    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.0.inner.unlock_range(start, end)
    }

    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.0.inner.query_lock_range(start, end)
    }
}

type RwDb = (Database, Arc<DeferredSyncBackend>);

fn begin_immediate_write(
    db: &Database,
    backend: &DeferredSyncBackend,
) -> io::Result<redb::WriteTransaction> {
    if backend.flush_sync()? {
        note_sync();
    }
    let mut tx = db.begin_write().map_err(tx_err_to_io)?;
    tx.set_durability(Durability::Immediate).map_err(set_dur_err_to_io)?;
    Ok(tx)
}

fn backend_err_to_io(e: BackendError) -> io::Error {
    match e {
        BackendError::Io(ioe) => ioe,
        BackendError::Other(other) => io::Error::other(other),
        BackendError::Unsupported => io::Error::new(io::ErrorKind::Unsupported, "unsupported storage backend operation"),
        other => io::Error::other(other.to_string()),
    }
}

#[derive(Default)]
enum DbHandle {
    #[default]
    None,
    ReadOnly(ReadOnlyDatabase),
    ReadWrite(Database, Arc<DeferredSyncBackend>),
}

impl DbHandle {
    fn is_open(&self) -> bool {
        !matches!(self, DbHandle::None)
    }

    fn is_writable(&self) -> bool {
        matches!(self, DbHandle::ReadWrite(_, _))
    }

    fn is_io_failed(&self) -> bool {
        matches!(self, DbHandle::ReadWrite(_, b) if b.is_io_failed())
    }

    fn close_and_clear(&mut self) {
        match std::mem::replace(self, DbHandle::None) {
            DbHandle::None => {}
            DbHandle::ReadOnly(ro) => {
                let _ = ro.close();
            }
            DbHandle::ReadWrite(db, backend) => {
                let _ = db.close();
                drop(backend);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TableKind {
    Containers,
    Volumes,
    VolumeSizes,
    Networks,
}

impl TableKind {
    fn kind_prefix(self) -> &'static str {
        match self {
            TableKind::Containers => "containers",
            TableKind::Volumes => "volumes",
            TableKind::VolumeSizes => "volume_sizes",
            TableKind::Networks => "networks",
        }
    }
}

#[derive(Default)]
struct Inner {
    db: DbHandle,
    /// Terminal flag set by [`StateDb::close`]: no later save may reopen the
    /// database or re-acquire its file lock.
    closed: bool,
    /// Set when `db` was closed to clear a latched `redb` I/O error even though
    /// `state.db` already exists on disk. Read paths must reopen rather than
    /// pretending the database is absent or unmigrated.
    io_reset: bool,
    /// Set when `state.db` exists on disk in a damaged state and recovery has
    /// not yet swapped in a valid marked replacement database.
    pending_corrupt_db: bool,
    /// `(dev, ino)` of the damaged `state.db` recorded when `pending_corrupt_db`
    /// was set, so deferred recovery never overwrites a database another writer
    /// already repaired.
    corrupt_file_id: Option<(u64, u64)>,
    /// If copying the corrupt `state.db` succeeded but creating/swapping the
    /// replacement failed, remember the saved copy so retries do not create
    /// duplicate copies.
    corrupt_copy_saved: Option<PathBuf>,
    /// Copies produced by deferred `retry_corrupt_recovery` or unreadable-row
    /// quarantine waiting to be merged into `Engine`'s damage view.
    recovered_copies: Vec<PathBuf>,
    /// Unreadable legacy rollback JSON errors observed during boot (for
    /// example `EACCES` or `EIO` reading `volumes.json` or `networks.json`),
    /// merged into `Engine`'s damage view so cleanup stays conservative.
    legacy_read_errors: Vec<String>,
    /// Set whenever a `Durability::None` commit succeeded since the last
    /// `Durability::Immediate` commit.
    dirty_since_sync: bool,
    /// Cached per-table migration status (reloaded whenever `state.db` is
    /// opened read-write or read-only).
    migrated: [bool; 4],
    /// Pending `META_BYTES` updates captured while deferred or read-only,
    /// partitioned per table so saving one table never commits and clears
    /// another table's pending rollback-merge metadata without its rows.
    pending_meta_bytes: [HashMap<String, Vec<u8>>; 4],
    /// Unreadable rows that could not yet be removed from their live table
    /// after export (for example on a read-only boot or after an I/O error):
    /// `(table_prefix, key) -> (raw_bytes, already_written_copy_path)`.
    /// Flushed inside `run_write_with_retry` before any save can run.
    preserved_unreadable: HashMap<(String, String), (Vec<u8>, Option<PathBuf>)>,
    last_containers: Option<HashMap<String, Vec<u8>>>,
    last_volumes: Option<HashMap<String, Vec<u8>>>,
    last_volume_sizes: Option<HashMap<String, u64>>,
    last_networks: Option<HashMap<String, Vec<u8>>>,
}

impl Inner {
    fn migrated_flag(&self, kind: TableKind) -> bool {
        self.migrated[kind as usize]
    }

    fn set_migrated_flag(&mut self, kind: TableKind, val: bool) {
        self.migrated[kind as usize] = val;
    }

    fn clear_diff_caches(&mut self) {
        self.last_containers = None;
        self.last_volumes = None;
        self.last_volume_sizes = None;
        self.last_networks = None;
    }

    fn reset_after_io_error(&mut self) {
        self.db.close_and_clear();
        self.io_reset = true;
        self.dirty_since_sync = false;
        self.migrated = [false; 4];
        self.clear_diff_caches();
    }

    fn preserved_keys_for(&self, kind: TableKind) -> HashSet<String> {
        let prefix = kind.kind_prefix();
        self.preserved_unreadable
            .keys()
            .filter(|(p, _)| p == prefix)
            .map(|(_, k)| k.clone())
            .collect()
    }
}

pub struct StateDb {
    path: PathBuf,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for StateDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateDb").field("path", &self.path).finish()
    }
}

impl StateDb {
    /// Opens or creates `<root>/state.db` for standalone callers (unit tests).
    #[cfg(test)]
    pub fn open(root: &Path) -> io::Result<Arc<Self>> {
        let (db, outcome) = Self::open_for_boot(root)?;
        match outcome {
            OpenOutcome::Clean | OpenOutcome::RecoveredCorrupt { .. } => Ok(db),
            OpenOutcome::DeferredReadOnly(e) => Err(e),
            OpenOutcome::CorruptUnsaved { error, copy_error, .. } => {
                Err(io::Error::other(format!("state.db is damaged ({error}) and no copy could be kept ({copy_error})")))
            }
        }
    }

    /// Opens or creates `<root>/state.db` for `Engine::boot`, preserving
    /// damaged databases as `0o600` `state.db.corrupt-*` copies, building new
    /// and recovery databases via atomic side files (never leaving a 0-byte or
    /// half-initialized `state.db`), and falling back to read-only mode when
    /// an existing clean `state.db` cannot be opened for writing.
    ///
    /// If an existing non-empty `state.db` cannot be opened even read-only
    /// (for example `0o000`, `ENOLCK`, or `RepairAborted` after an unclean
    /// shutdown on read-only storage), returns `Err` rather than treating the
    /// database as absent or corrupt.
    pub fn open_for_boot(root: &Path) -> io::Result<(Arc<Self>, OpenOutcome)> {
        let path = root.join(FILE_NAME);
        if let Err(e) = fs::create_dir_all(root)
            && !is_readonly_err(&e)
        {
            return Err(e);
        }
        remove_stale_init_files(&path);

        match fs::metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match create_and_publish_new_db(&path, false, None) {
                    Ok((db, backend)) => {
                        let migrated = read_migrated_flags(&db)?;
                        Ok((
                            Arc::new(Self::from_inner(
                                path,
                                Inner {
                                    db: DbHandle::ReadWrite(db, backend),
                                    migrated,
                                    ..Default::default()
                                },
                            )),
                            OpenOutcome::Clean,
                        ))
                    }
                    Err(e) if is_deferrable_boot_err(&e) => {
                        crate::diag::warn!(
                            "could not create state.db on boot; continuing in deferred mode until writable",
                            path = path.display(),
                            error = e
                        );
                        Ok((Arc::new(Self::from_inner(path, Inner::default())), OpenOutcome::DeferredReadOnly(e)))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
            Ok(meta) if meta.len() == 0 => Self::recover_corrupt(&path, "state.db is empty (0 bytes)".into(), Some((meta.dev(), meta.ino()))),
            Ok(meta) => {
                let file_id = Some((meta.dev(), meta.ino()));
                match open_existing_rw_db(&path) {
                    Ok((db, backend)) => {
                        verify_and_init_tables(&db)?;
                        let migrated = read_migrated_flags(&db)?;
                        Ok((
                            Arc::new(Self::from_inner(
                                path,
                                Inner {
                                    db: DbHandle::ReadWrite(db, backend),
                                    migrated,
                                    ..Default::default()
                                },
                            )),
                            OpenOutcome::Clean,
                        ))
                    }
                    Err(e) if is_corrupt_db_error(&e) => Self::recover_corrupt(&path, e.to_string(), file_id),
                    Err(e) => {
                        let ioe = db_err_to_io(e);
                        if !is_deferrable_boot_err(&ioe) {
                            return Err(ioe);
                        }
                        // Existing `state.db` cannot be opened read-write (for
                        // example `EROFS` or `0o400`): try opening read-only so
                        // existing containers, volumes, and networks still load.
                        match Database::builder().set_check_integrity_on_open(true).open_read_only(&path) {
                            Ok(ro) => {
                                verify_schema_ro(&ro)?;
                                let migrated = read_migrated_flags_ro(&ro)?;
                                crate::diag::warn!(
                                    "state.db is not writable on boot; opened read-only until storage is writable",
                                    path = path.display(),
                                    error = ioe
                                );
                                Ok((
                                    Arc::new(Self::from_inner(
                                        path,
                                        Inner {
                                            db: DbHandle::ReadOnly(ro),
                                            migrated,
                                            ..Default::default()
                                        },
                                    )),
                                    OpenOutcome::DeferredReadOnly(ioe),
                                ))
                            }
                            // True file corruption (never `RepairAborted`, which
                            // means an intact DB needs writable crash recovery!).
                            Err(ro_err) if is_corrupt_db_error(&ro_err) => {
                                Self::recover_corrupt(&path, ro_err.to_string(), file_id)
                            }
                            Err(DatabaseError::RepairAborted) => Err(io::Error::new(
                                ioe.kind(),
                                format!(
                                    "state.db needs crash recovery before it can be read, but storage is not writable ({ioe})"
                                ),
                            )),
                            // Never treat an existing unreadable `state.db`
                            // (e.g. `0o000` or unsupported locks) as absent:
                            // returning Err prevents sweeping logs/layers or
                            // overwriting existing rows with stale legacy JSON.
                            Err(ro_err) => Err(db_err_to_io(ro_err)),
                        }
                    }
                }
            }
        }
    }

    fn from_inner(path: PathBuf, inner: Inner) -> Self {
        Self {
            path,
            inner: Mutex::new(inner),
        }
    }

    fn recover_corrupt(path: &Path, error: String, file_id: Option<(u64, u64)>) -> io::Result<(Arc<Self>, OpenOutcome)> {
        // Serialize corrupt recovery across concurrent processes. Never
        // proceed unlocked: if the lock cannot be acquired (for example, a
        // read-only directory), keep the damaged database untouched and defer
        // recovery until writable.
        let _recover_lock = match acquire_recovery_lock(path) {
            Ok(lock) => lock,
            Err(lock_err) => {
                return Ok((
                    Arc::new(Self::from_inner(
                        path.to_path_buf(),
                        Inner {
                            pending_corrupt_db: true,
                            corrupt_file_id: file_id,
                            ..Default::default()
                        },
                    )),
                    OpenOutcome::CorruptUnsaved {
                        error,
                        copy_error: lock_err.to_string(),
                        copy: None,
                    },
                ));
            }
        };
        // Another writer may have finished recovery while we waited on the lock.
        if let Ok(meta) = fs::metadata(path)
            && meta.len() > 0
        {
            match revalidate_corrupt_under_lock(path)? {
                Revalidated::StillCorrupt => {}
                Revalidated::Repaired((db, backend)) => {
                    verify_and_init_tables(&db)?;
                    let migrated = read_migrated_flags(&db)?;
                    return Ok((
                        Arc::new(Self::from_inner(
                            path.to_path_buf(),
                            Inner {
                                db: DbHandle::ReadWrite(db, backend),
                                migrated,
                                ..Default::default()
                            },
                        )),
                        OpenOutcome::Clean,
                    ));
                }
                Revalidated::RepairedReadOnly(ro, ioe) => {
                    verify_schema_ro(&ro)?;
                    let migrated = read_migrated_flags_ro(&ro)?;
                    return Ok((
                        Arc::new(Self::from_inner(
                            path.to_path_buf(),
                            Inner {
                                db: DbHandle::ReadOnly(ro),
                                migrated,
                                ..Default::default()
                            },
                        )),
                        OpenOutcome::DeferredReadOnly(ioe),
                    ));
                }
            }
        }
        let copy = match copy_corrupt_db(path) {
            Ok(c) => c,
            Err(copy_err) => {
                return Ok((
                    Arc::new(Self::from_inner(
                        path.to_path_buf(),
                        Inner {
                            pending_corrupt_db: true,
                            corrupt_file_id: file_id,
                            ..Default::default()
                        },
                    )),
                    OpenOutcome::CorruptUnsaved {
                        error,
                        copy_error: copy_err.to_string(),
                        copy: None,
                    },
                ));
            }
        };
        let root = path.parent().unwrap_or(Path::new("."));
        match build_and_swap_recovery_db(path, root) {
            Ok((db, backend)) => {
                let migrated = read_migrated_flags(&db)?;
                Ok((
                    Arc::new(Self::from_inner(
                        path.to_path_buf(),
                        Inner {
                            db: DbHandle::ReadWrite(db, backend),
                            migrated,
                            ..Default::default()
                        },
                    )),
                    OpenOutcome::RecoveredCorrupt { copy, error },
                ))
            }
            Err(swap_err) => Ok((
                Arc::new(Self::from_inner(
                    path.to_path_buf(),
                    Inner {
                        pending_corrupt_db: true,
                        corrupt_file_id: file_id,
                        corrupt_copy_saved: Some(copy.clone()),
                        ..Default::default()
                    },
                )),
                OpenOutcome::CorruptUnsaved {
                    error,
                    copy_error: format!(
                        "copied to {}, but could not initialize recovery state.db: {swap_err}",
                        copy.display()
                    ),
                    copy: Some(copy),
                },
            )),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the underlying database file is currently open (read-write or
    /// read-only).
    #[cfg(test)]
    pub fn is_open(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            let _ = self.reopen_for_read_locked(&mut g);
        }
        g.db.is_open()
    }

    /// Whether the underlying database is currently open for writing.
    pub fn is_writable(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            let _ = self.reopen_for_read_locked(&mut g);
        }
        g.db.is_writable()
    }

    /// Whether a damaged `state.db` is still waiting for recovery before any
    /// save can proceed.
    pub fn has_pending_corrupt_db(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).pending_corrupt_db
    }

    /// Drains any `state.db.corrupt-*` copies produced by deferred recovery
    /// or unreadable-row quarantine, along with the current pending-unreadable
    /// keys and `pending_corrupt_db` flag, atomically under a single lock so
    /// concurrent flushes cannot create a gap in deletion protection.
    pub fn take_damage_state(&self) -> (Vec<PathBuf>, Vec<String>, bool) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let copies = std::mem::take(&mut g.recovered_copies);
        let mut pending: Vec<String> = g
            .preserved_unreadable
            .keys()
            .map(|(kind, k)| format!("{kind}:{k}"))
            .collect();
        pending.sort();
        (copies, pending, g.pending_corrupt_db)
    }

    /// Records a non-`NotFound` error reading a legacy rollback `.json` file
    /// at boot so `Engine` keeps damage protection active instead of treating
    /// an unreadable file as unchanged.
    pub fn record_legacy_read_error(&self, msg: String) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.legacy_read_errors.push(msg);
    }

    /// Takes any legacy rollback JSON read errors recorded at boot.
    pub fn take_legacy_read_errors(&self) -> Vec<String> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut g.legacy_read_errors)
    }

    /// Records the legacy `.json` SHA-256 fingerprint and seen IDs/names read
    /// at boot so deferred or read-only saves commit them atomically on the
    /// next writable transaction for that table.
    pub fn remember_legacy_state(&self, migration_key: &str, bytes: Option<&[u8]>, seen_ids: &[String]) {
        let Some(kind) = table_kind_for_key(migration_key) else {
            return;
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let slot = &mut g.pending_meta_bytes[kind as usize];
        slot.insert(fp_meta_key(migration_key), legacy_fingerprint_bytes(bytes));
        slot.insert(ids_meta_key(migration_key), encode_legacy_ids(seen_ids));
    }

    /// Returns `(legacy_sha256, legacy_ids)` stored in `META_BYTES` for
    /// `migration_key`, or `Ok(None)` if either key is missing (preventing
    /// resurrection of deleted entries when upgrading from a fingerprint-only
    /// database).
    pub fn legacy_state(&self, migration_key: &str) -> io::Result<Option<(Vec<u8>, HashSet<String>)>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            self.reopen_for_read_locked(&mut g)?;
        }
        let fp_key = fp_meta_key(migration_key);
        let ids_key = ids_meta_key(migration_key);
        let (fp, ids_bytes) = match &g.db {
            DbHandle::None => return Ok(None),
            DbHandle::ReadOnly(ro) => (read_meta_bytes_ro(ro, &fp_key)?, read_meta_bytes_ro(ro, &ids_key)?),
            DbHandle::ReadWrite(db, _) => (read_meta_bytes(db, &fp_key)?, read_meta_bytes(db, &ids_key)?),
        };
        let (Some(fp), Some(ids_bytes)) = (fp, ids_bytes) else {
            return Ok(None);
        };
        Ok(Some((fp, decode_legacy_ids(&ids_bytes))))
    }

    /// Atomically commits merged rows (if `entries` is `Some`) together with
    /// the updated legacy SHA-256 fingerprint and seen IDs/names in ONE
    /// `Durability::Immediate` transaction. On a read-only database, queues
    /// the updated metadata in that table's own `pending_meta_bytes` slot so
    /// only that table's first writable save commits it alongside its rows.
    pub fn commit_legacy_merge(
        &self,
        migration_key: &str,
        entries: Option<&[(String, Vec<u8>)]>,
        legacy_bytes: Option<&[u8]>,
        seen_ids: &[String],
    ) -> io::Result<()> {
        let Some(kind) = table_kind_for_key(migration_key) else {
            return Err(io::Error::other("unsupported merge table"));
        };
        let fp = legacy_fingerprint_bytes(legacy_bytes);
        let ids_enc = encode_legacy_ids(seen_ids);
        let fp_key = fp_meta_key(migration_key);
        let ids_key = ids_meta_key(migration_key);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        {
            let slot = &mut g.pending_meta_bytes[kind as usize];
            slot.insert(fp_key, fp);
            slot.insert(ids_key, ids_enc);
        }
        if !g.db.is_writable() && !g.io_reset {
            return Ok(());
        }
        let next_map: Option<HashMap<String, Vec<u8>>> =
            entries.map(|e| e.iter().cloned().collect());
        self.run_write_with_retry(&mut g, |db, backend, inner, _| {
            let tx = begin_immediate_write(db, backend)?;
            {
                if let Some(next) = next_map.as_ref() {
                    let preserved = inner.preserved_keys_for(kind);
                    match kind {
                        TableKind::Containers => {
                            let mut tbl = tx.open_table(CONTAINERS).map_err(tbl_err_to_io)?;
                            write_bytes_diff(&mut tbl, inner.last_containers.as_ref(), next, &preserved)?;
                        }
                        TableKind::Volumes => {
                            let mut tbl = tx.open_table(VOLUMES).map_err(tbl_err_to_io)?;
                            write_bytes_diff(&mut tbl, inner.last_volumes.as_ref(), next, &preserved)?;
                        }
                        TableKind::Networks => {
                            let mut tbl = tx.open_table(NETWORKS).map_err(tbl_err_to_io)?;
                            write_bytes_diff(&mut tbl, inner.last_networks.as_ref(), next, &preserved)?;
                        }
                        TableKind::VolumeSizes => {}
                    }
                }
                let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                for (k, v) in &inner.pending_meta_bytes[kind as usize] {
                    mb.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            Ok(())
        })?;
        g.dirty_since_sync = false;
        g.pending_meta_bytes[kind as usize].clear();
        if let Some(next) = next_map {
            match kind {
                TableKind::Containers => g.last_containers = Some(next),
                TableKind::Volumes => g.last_volumes = Some(next),
                TableKind::Networks => g.last_networks = Some(next),
                TableKind::VolumeSizes => {}
            }
        }
        Ok(())
    }

    /// Retries copying a previously damaged `state.db` aside (if not already
    /// copied) and atomically swapping in a fresh recovery database with all
    /// migration markers set.
    pub fn retry_corrupt_recovery(&self) -> io::Result<Option<PathBuf>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.retry_corrupt_recovery_locked(&mut g)
    }

    fn retry_corrupt_recovery_locked(&self, g: &mut Inner) -> io::Result<Option<PathBuf>> {
        if g.closed {
            return Err(io::Error::other("state.db is closed"));
        }
        if !g.pending_corrupt_db {
            return Ok(None);
        }
        // Hold an exclusive advisory lock across validation, backup, and
        // atomic swap so concurrent recovery writers cannot race and replace
        // an already-repaired live database.
        let _recover_lock = acquire_recovery_lock(&self.path)?;
        // Guard against overwriting a live database that another writer
        // already repaired while this handle was waiting on permissions.
        match fs::metadata(&self.path) {
            Ok(meta) => {
                let current_id = (meta.dev(), meta.ino());
                if g.corrupt_file_id.is_some_and(|orig| orig != current_id) {
                    return Err(io::Error::other(
                        "state.db was replaced by another process while recovery was pending; restart required",
                    ));
                }
                if meta.len() > 0 {
                    match revalidate_corrupt_under_lock(&self.path) {
                        Ok(Revalidated::StillCorrupt) => {}
                        Ok(Revalidated::Repaired((valid_db, _))) => {
                            let _ = valid_db.close();
                            return Err(io::Error::other(
                                "state.db is now readable (repaired by another process); restart required",
                            ));
                        }
                        Ok(Revalidated::RepairedReadOnly(ro, _)) => {
                            let _ = ro.close();
                            return Err(io::Error::other(
                                "state.db is now readable (repaired by another process); restart required",
                            ));
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Only continue if we already saved the corrupt copy earlier;
                // otherwise we cannot tell what happened to the file.
                if !g.corrupt_copy_saved.as_ref().is_some_and(|p| p.is_file())
                    && kiri_image::jsonfile::kept_copies(&self.path)
                        .ok()
                        .and_then(|v| v.into_iter().filter(|p| p.is_file()).last())
                        .is_none()
                {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }

        let copy = match g.corrupt_copy_saved.clone() {
            Some(existing) if existing.is_file() => existing,
            _ => {
                g.corrupt_copy_saved = None;
                match copy_corrupt_db(&self.path) {
                    Ok(c) => {
                        g.corrupt_copy_saved = Some(c.clone());
                        c
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        match kiri_image::jsonfile::kept_copies(&self.path)
                            .ok()
                            .and_then(|v| v.into_iter().filter(|p| p.is_file()).last())
                        {
                            Some(existing) => {
                                g.corrupt_copy_saved = Some(existing.clone());
                                existing
                            }
                            None => return Err(e),
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let root = self.path.parent().unwrap_or(Path::new("."));
        let (db, backend) = build_and_swap_recovery_db(&self.path, root)?;
        let migrated = read_migrated_flags(&db)?;
        g.db.close_and_clear();
        g.db = DbHandle::ReadWrite(db, backend);
        g.io_reset = false;
        g.migrated = migrated;
        g.pending_corrupt_db = false;
        g.corrupt_file_id = None;
        g.corrupt_copy_saved = None;
        g.dirty_since_sync = false;
        g.clear_diff_caches();
        g.recovered_copies.push(copy.clone());
        Ok(Some(copy))
    }

    /// Reopens an existing `state.db` for reading after `reset_after_io_error`
    /// closed a latched handle, so subsequent boot reads (`is_migrated`,
    /// `load_*`) never mistake an already-migrated table for unmigrated.
    fn reopen_for_read_locked(&self, g: &mut Inner) -> io::Result<()> {
        if g.closed {
            return Err(io::Error::other("state.db is closed"));
        }
        if g.db.is_open() {
            g.io_reset = false;
            return Ok(());
        }
        match open_existing_rw_db(&self.path) {
            Ok((db, backend)) => {
                verify_and_init_tables(&db)?;
                let migrated = read_migrated_flags(&db)?;
                g.db = DbHandle::ReadWrite(db, backend);
                g.migrated = migrated;
                g.io_reset = false;
                Ok(())
            }
            Err(rw_err) => {
                let rw_io = db_err_to_io(rw_err);
                match Database::builder().set_check_integrity_on_open(true).open_read_only(&self.path) {
                    Ok(ro) => {
                        verify_schema_ro(&ro)?;
                        let migrated = read_migrated_flags_ro(&ro)?;
                        g.db = DbHandle::ReadOnly(ro);
                        g.migrated = migrated;
                        g.io_reset = false;
                        Ok(())
                    }
                    Err(_) => Err(rw_io),
                }
            }
        }
    }

    /// Exports any `preserved_unreadable` rows collected while read-only (or
    /// after an I/O error) to `0o600` `state.db.corrupt-<secs>-<seq>` files
    /// (reusing any copy already written for a row) and removes them from
    /// their live tables BEFORE any subsequent save can run or overwrite them.
    fn flush_preserved_unreadable_locked(&self, g: &mut Inner) -> io::Result<()> {
        if g.preserved_unreadable.is_empty() {
            return Ok(());
        }
        let items: Vec<((String, String), Vec<u8>, Option<PathBuf>)> = g
            .preserved_unreadable
            .iter()
            .map(|(k, (raw, copy))| (k.clone(), raw.clone(), copy.clone()))
            .collect();
        for ((kind, key), raw, existing_copy) in items {
            let copy = match existing_copy {
                Some(c) if c.exists() => c,
                _ => {
                    let c = write_corrupt_row_copy(&self.path, &kind, &key, &raw)?;
                    if let Some(entry) = g.preserved_unreadable.get_mut(&(kind.clone(), key.clone())) {
                        entry.1 = Some(c.clone());
                    }
                    c
                }
            };
            let tbl_def = match kind.as_str() {
                "containers" => Some(CONTAINERS),
                "volumes" => Some(VOLUMES),
                "networks" => Some(NETWORKS),
                _ => None,
            };
            if let Some(def) = tbl_def {
                let DbHandle::ReadWrite(db, backend) = &g.db else {
                    return Err(io::Error::other("state.db is not writable"));
                };
                let tx = begin_immediate_write(db, backend)?;
                {
                    let mut live = tx.open_table(def).map_err(tbl_err_to_io)?;
                    if live.get(key.as_str()).map_err(storage_err_to_io)?.is_some_and(|v| v.value() == raw.as_slice()) {
                        let _ = live.remove(key.as_str()).map_err(storage_err_to_io)?;
                    }
                }
                tx.commit().map_err(commit_err_to_io)?;
                g.dirty_since_sync = false;
            }
            g.preserved_unreadable.remove(&(kind.clone(), key.clone()));
            match kind.as_str() {
                "containers" => {
                    if let Some(m) = g.last_containers.as_mut() {
                        m.remove(&key);
                    }
                }
                "volumes" => {
                    if let Some(m) = g.last_volumes.as_mut() {
                        m.remove(&key);
                    }
                }
                "networks" => {
                    if let Some(m) = g.last_networks.as_mut() {
                        m.remove(&key);
                    }
                }
                _ => {}
            }
            if !g.recovered_copies.contains(&copy) {
                g.recovered_copies.push(copy);
            }
        }
        Ok(())
    }

    /// Ensures `state.db` is open read-write. Upgrades a `ReadOnly` handle or
    /// creates/opens a deferred database without setting any migration markers
    /// (markers are always committed atomically inside the table write itself).
    fn ensure_writable_locked(&self, g: &mut Inner) -> io::Result<()> {
        if g.closed {
            return Err(io::Error::other("state.db is closed"));
        }
        if g.pending_corrupt_db {
            let _ = self.retry_corrupt_recovery_locked(g)?;
        }
        if !g.db.is_writable() {
            let had_ro = matches!(g.db, DbHandle::ReadOnly(_));
            if had_ro {
                // Release the read-only lock before opening read-write.
                g.db.close_and_clear();
            }
            let opened = match fs::metadata(&self.path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    create_and_publish_new_db(&self.path, false, None)
                }
                Err(e) => Err(e),
                Ok(meta) if meta.len() == 0 => {
                    Err(io::Error::new(io::ErrorKind::InvalidData, "state.db is empty (0 bytes)"))
                }
                Ok(_) => open_existing_rw_db(&self.path)
                    .map_err(db_err_to_io)
                    .and_then(|(db, backend)| verify_and_init_tables(&db).map(|()| (db, backend))),
            };
            match opened {
                Ok((db, backend)) => {
                    let migrated = read_migrated_flags(&db)?;
                    g.db = DbHandle::ReadWrite(db, backend);
                    g.migrated = migrated;
                    g.io_reset = false;
                }
                Err(e) => {
                    if had_ro
                        && let Ok(ro) = Database::builder().set_check_integrity_on_open(true).open_read_only(&self.path)
                    {
                        g.db = DbHandle::ReadOnly(ro);
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// Runs a write operation against `state.db`. Flushes any pending
    /// unreadable-row exports first, and if `redb` reports a latched
    /// `PreviousIo` error or a storage I/O error during either the flush or
    /// the write itself, drops the latched handle and clears diff caches so
    /// the next write (or one immediate retry for `PreviousIo`) reopens
    /// cleanly without leaking duplicate corrupt copies.
    fn run_write_with_retry<T>(
        &self,
        g: &mut Inner,
        mut op: impl FnMut(&Database, &DeferredSyncBackend, &Inner, bool) -> io::Result<T>,
    ) -> io::Result<T> {
        for attempt in 0..2 {
            self.ensure_writable_locked(g)?;
            let res = self.flush_preserved_unreadable_locked(g).and_then(|()| {
                let DbHandle::ReadWrite(db, backend) = &g.db else {
                    return Err(io::Error::other("state.db is not open"));
                };
                backend.check_not_failed().map_err(backend_err_to_io)?;
                op(db, backend, g, attempt > 0)
            });
            match res {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let is_latched = is_previous_io_err(&e);
                    if is_latched || is_latching_storage_io(&e) {
                        g.reset_after_io_error();
                        if is_latched && attempt == 0 {
                            continue;
                        }
                    }
                    return Err(e);
                }
            }
        }
        Err(io::Error::other("state.db write retry exhausted"))
    }

    /// Returns `true` if `key` has been migrated into `state.db`. Returns
    /// `false` if the database has never been created yet (deferred first boot).
    /// If the handle was dropped due to an earlier I/O error, reopens first so
    /// already-migrated tables are never mistaken for unmigrated.
    pub fn is_migrated(&self, key: &str) -> io::Result<bool> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            self.reopen_for_read_locked(&mut g)?;
        }
        match &g.db {
            DbHandle::None => Ok(false),
            DbHandle::ReadOnly(ro) => read_migrated_flag_ro(ro, key),
            DbHandle::ReadWrite(db, _) => read_migrated_flag(db, key),
        }
    }

    /// Preserves an unreadable JSON row by writing a `0o600`
    /// `state.db.corrupt-<secs>-<seq>` copy and removing the damaged row from
    /// its live table so subsequent saves cannot silently erase it and damage
    /// protection stays active until the copy is removed. When read-only,
    /// keeps the row in `preserved_unreadable` until `run_write_with_retry`
    /// exports it before any save can run.
    pub fn quarantine_row(&self, kind: &str, key: &str, raw: &[u8]) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let table = match kind {
            "containers" => Some(CONTAINERS),
            "volumes" => Some(VOLUMES),
            "networks" => Some(NETWORKS),
            _ => None,
        };
        let mut written_copy: Option<PathBuf> = None;
        let exported = if let (DbHandle::ReadWrite(db, backend), Some(tbl_def)) = (&g.db, table) {
            write_corrupt_row_copy(&self.path, kind, key, raw).and_then(|copy| {
                written_copy = Some(copy.clone());
                let tx = begin_immediate_write(db, backend)?;
                {
                    let mut live = tx.open_table(tbl_def).map_err(tbl_err_to_io)?;
                    let _ = live.remove(key).map_err(storage_err_to_io)?;
                }
                tx.commit().map_err(commit_err_to_io)?;
                Ok(copy)
            })
        } else {
            Err(io::Error::other("not writable"))
        };
        match exported {
            Ok(copy) => {
                g.dirty_since_sync = false;
                match kind {
                    "containers" => {
                        if let Some(m) = g.last_containers.as_mut() {
                            m.remove(key);
                        }
                    }
                    "volumes" => {
                        if let Some(m) = g.last_volumes.as_mut() {
                            m.remove(key);
                        }
                    }
                    "networks" => {
                        if let Some(m) = g.last_networks.as_mut() {
                            m.remove(key);
                        }
                    }
                    _ => {}
                }
                if !g.recovered_copies.contains(&copy) {
                    g.recovered_copies.push(copy);
                }
            }
            Err(e) => {
                if is_previous_io_err(&e) || is_latching_storage_io(&e) {
                    g.reset_after_io_error();
                }
                g.preserved_unreadable
                    .insert((kind.to_owned(), key.to_owned()), (raw.to_vec(), written_copy));
            }
        }
    }

    /// Returns keys of unreadable rows still waiting in memory to be exported
    /// to a `.corrupt-*` copy (when booted read-only).
    #[cfg(test)]
    pub fn preserved_unreadable_keys(&self) -> Vec<String> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut keys: Vec<String> = g
            .preserved_unreadable
            .keys()
            .map(|(kind, k)| format!("{kind}:{k}"))
            .collect();
        keys.sort();
        keys
    }

    /// Loads all container records `(id, json_bytes)` and seeds the diff cache.
    pub fn load_containers(&self) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            self.reopen_for_read_locked(&mut g)?;
        }
        let out = match &g.db {
            DbHandle::None => return Ok(Vec::new()),
            DbHandle::ReadOnly(ro) => read_bytes_table_ro(ro, CONTAINERS)?,
            DbHandle::ReadWrite(db, _) => read_bytes_table(db, CONTAINERS)?,
        };
        g.last_containers = Some(out.iter().cloned().collect());
        Ok(out)
    }

    /// Atomically imports legacy container records, marks `KEY_CONTAINERS`, and
    /// stores the legacy SHA-256 fingerprint + seen IDs in one durable transaction.
    pub fn migrate_containers(
        &self,
        entries: &[(String, Vec<u8>)],
        legacy_bytes: Option<&[u8]>,
        seen_ids: &[String],
    ) -> io::Result<()> {
        let fp_key = fp_meta_key(KEY_CONTAINERS);
        let ids_key = ids_meta_key(KEY_CONTAINERS);
        let fp = legacy_fingerprint_bytes(legacy_bytes);
        let ids_enc = encode_legacy_ids(seen_ids);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        {
            let slot = &mut g.pending_meta_bytes[TableKind::Containers as usize];
            slot.insert(fp_key, fp);
            slot.insert(ids_key, ids_enc);
        }
        if !g.db.is_writable() && !g.io_reset {
            return Ok(());
        }
        self.run_write_with_retry(&mut g, |db, backend, inner, _| {
            let tx = begin_immediate_write(db, backend)?;
            {
                let mut tbl = tx.open_table(CONTAINERS).map_err(tbl_err_to_io)?;
                clear_bytes_table(&mut tbl)?;
                for (k, v) in entries {
                    tbl.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
                let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                meta.insert(KEY_CONTAINERS, 1u64).map_err(storage_err_to_io)?;
                let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                for (k, v) in &inner.pending_meta_bytes[TableKind::Containers as usize] {
                    mb.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            Ok(())
        })?;
        g.dirty_since_sync = false;
        g.set_migrated_flag(TableKind::Containers, true);
        g.pending_meta_bytes[TableKind::Containers as usize].clear();
        g.last_containers = Some(entries.iter().cloned().collect());
        Ok(())
    }

    /// Saves container records incrementally.
    ///
    /// - [`SaveDurability::Deferred`]: commits with `Durability::None` (no
    ///   disk I/O inline) and asks the caller to wake `kiri-sync` with
    ///   [`SyncWake::Debounced`]. Used for high-frequency status updates.
    /// - [`SaveDurability::PageCache`]: publishes all modified pages and the
    ///   new header slot to the OS page cache via `Durability::Immediate`
    ///   while handing off physical `fdatasync` to `kiri-sync`
    ///   ([`SyncWake::Immediate`]). Survives immediate `SIGKILL` without
    ///   stalling `create`/`remove` on disk sync.
    /// - [`SaveDurability::Immediate`]: full synchronous `Durability::Immediate`
    ///   + `fdatasync` before returning.
    ///
    /// First-time migration markers and pending `META_BYTES` flushes always
    /// commit with full synchronous `fdatasync`.
    pub fn save_containers(&self, entries: &[(String, Vec<u8>)], mode: SaveDurability) -> io::Result<SyncWake> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return Err(io::Error::other("state.db is closed"));
        }
        let next: HashMap<String, Vec<u8>> = entries.iter().cloned().collect();
        let needs_marker_pre = !g.migrated_flag(TableKind::Containers);
        if !needs_marker_pre
            && !g.pending_corrupt_db
            && !g.io_reset
            && !g.db.is_io_failed()
            && !(mode != SaveDurability::Deferred && g.dirty_since_sync)
            && g.pending_meta_bytes[TableKind::Containers as usize].is_empty()
            && g.preserved_unreadable.is_empty()
            && let Some(prev) = g.last_containers.as_ref()
            && *prev == next
        {
            return match mode {
                SaveDurability::Deferred => Ok(SyncWake::None),
                SaveDurability::PageCache => {
                    if let DbHandle::ReadWrite(_, backend) = &g.db
                        && backend.has_unsynced()
                    {
                        Ok(SyncWake::Immediate)
                    } else {
                        Ok(SyncWake::None)
                    }
                }
                SaveDurability::Immediate => {
                    if let DbHandle::ReadWrite(_, backend) = &g.db {
                        match backend.flush_sync() {
                            Ok(true) => note_sync(),
                            Ok(false) => {}
                            Err(e) => {
                                g.reset_after_io_error();
                                return Err(e);
                            }
                        }
                    }
                    Ok(SyncWake::None)
                }
            };
        }
        let mut wake = SyncWake::None;
        let mut clear_dirty = false;
        self.run_write_with_retry(&mut g, |db, backend, inner, retrying| {
            let needs_marker = !inner.migrated_flag(TableKind::Containers);
            let pending_meta = &inner.pending_meta_bytes[TableKind::Containers as usize];
            let has_pending_meta = !pending_meta.is_empty();
            let prev = inner.last_containers.as_ref();
            let durable_tx = mode != SaveDurability::Deferred || needs_marker || has_pending_meta || retrying;
            let defer_fsync = mode == SaveDurability::PageCache && !needs_marker && !has_pending_meta && !retrying;
            let preserved = inner.preserved_keys_for(TableKind::Containers);

            let tx = if durable_tx {
                begin_immediate_write(db, backend)?
            } else {
                let mut tx = db.begin_write().map_err(tx_err_to_io)?;
                tx.set_durability(Durability::None).map_err(set_dur_err_to_io)?;
                tx
            };
            {
                let mut tbl = tx.open_table(CONTAINERS).map_err(tbl_err_to_io)?;
                write_bytes_diff(&mut tbl, prev, &next, &preserved)?;
                if needs_marker {
                    let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                    meta.insert(KEY_CONTAINERS, 1u64).map_err(storage_err_to_io)?;
                }
                if has_pending_meta {
                    let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                    for (k, v) in pending_meta {
                        mb.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                    }
                }
            }
            if defer_fsync {
                let _defer = DeferSyncGuard::new(backend);
                tx.commit().map_err(commit_err_to_io)?;
                clear_dirty = true;
                wake = SyncWake::Immediate;
            } else {
                tx.commit().map_err(commit_err_to_io)?;
                if durable_tx {
                    note_sync();
                    clear_dirty = true;
                    wake = SyncWake::None;
                } else {
                    clear_dirty = false;
                    wake = SyncWake::Debounced;
                }
            }
            Ok(())
        })?;
        g.set_migrated_flag(TableKind::Containers, true);
        g.pending_meta_bytes[TableKind::Containers as usize].clear();
        g.last_containers = Some(next);
        if clear_dirty {
            g.dirty_since_sync = false;
        } else {
            g.dirty_since_sync = true;
        }
        Ok(wake)
    }

    /// Loads all volume records `(name, json_bytes)` and seeds the diff cache.
    pub fn load_volumes(&self) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            self.reopen_for_read_locked(&mut g)?;
        }
        let out = match &g.db {
            DbHandle::None => return Ok(Vec::new()),
            DbHandle::ReadOnly(ro) => read_bytes_table_ro(ro, VOLUMES)?,
            DbHandle::ReadWrite(db, _) => read_bytes_table(db, VOLUMES)?,
        };
        g.last_volumes = Some(out.iter().cloned().collect());
        Ok(out)
    }

    /// Atomically imports legacy volume records, marks `KEY_VOLUMES`, and
    /// stores the legacy SHA-256 fingerprint + seen names in one durable transaction.
    pub fn migrate_volumes(
        &self,
        entries: &[(String, Vec<u8>)],
        legacy_bytes: Option<&[u8]>,
        seen_names: &[String],
    ) -> io::Result<()> {
        let fp_key = fp_meta_key(KEY_VOLUMES);
        let ids_key = ids_meta_key(KEY_VOLUMES);
        let fp = legacy_fingerprint_bytes(legacy_bytes);
        let ids_enc = encode_legacy_ids(seen_names);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        {
            let slot = &mut g.pending_meta_bytes[TableKind::Volumes as usize];
            slot.insert(fp_key, fp);
            slot.insert(ids_key, ids_enc);
        }
        if !g.db.is_writable() && !g.io_reset {
            return Ok(());
        }
        self.run_write_with_retry(&mut g, |db, backend, inner, _| {
            let tx = begin_immediate_write(db, backend)?;
            {
                let mut tbl = tx.open_table(VOLUMES).map_err(tbl_err_to_io)?;
                clear_bytes_table(&mut tbl)?;
                for (k, v) in entries {
                    tbl.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
                let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                meta.insert(KEY_VOLUMES, 1u64).map_err(storage_err_to_io)?;
                let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                for (k, v) in &inner.pending_meta_bytes[TableKind::Volumes as usize] {
                    mb.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            Ok(())
        })?;
        g.dirty_since_sync = false;
        g.set_migrated_flag(TableKind::Volumes, true);
        g.pending_meta_bytes[TableKind::Volumes as usize].clear();
        g.last_volumes = Some(entries.iter().cloned().collect());
        Ok(())
    }

    /// Saves volume records incrementally with immediate durability. Sets
    /// `KEY_VOLUMES` and flushes this table's pending `META_BYTES` in the same
    /// transaction.
    pub fn save_volumes(&self, entries: &[(String, Vec<u8>)]) -> io::Result<bool> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return Err(io::Error::other("state.db is closed"));
        }
        let next: HashMap<String, Vec<u8>> = entries.iter().cloned().collect();
        if g.migrated_flag(TableKind::Volumes)
            && !g.pending_corrupt_db
            && !g.io_reset
            && !g.db.is_io_failed()
            && g.pending_meta_bytes[TableKind::Volumes as usize].is_empty()
            && g.preserved_unreadable.is_empty()
            && let Some(prev) = g.last_volumes.as_ref()
            && *prev == next
        {
            return Ok(false);
        }
        self.run_write_with_retry(&mut g, |db, backend, inner, _| {
            let needs_marker = !inner.migrated_flag(TableKind::Volumes);
            let pending_meta = &inner.pending_meta_bytes[TableKind::Volumes as usize];
            let has_pending_meta = !pending_meta.is_empty();
            let prev = inner.last_volumes.as_ref();
            let preserved = inner.preserved_keys_for(TableKind::Volumes);
            let tx = begin_immediate_write(db, backend)?;
            {
                let mut tbl = tx.open_table(VOLUMES).map_err(tbl_err_to_io)?;
                write_bytes_diff(&mut tbl, prev, &next, &preserved)?;
                if needs_marker {
                    let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                    meta.insert(KEY_VOLUMES, 1u64).map_err(storage_err_to_io)?;
                }
                if has_pending_meta {
                    let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                    for (k, v) in pending_meta {
                        mb.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                    }
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            Ok(())
        })?;
        g.dirty_since_sync = false;
        g.set_migrated_flag(TableKind::Volumes, true);
        g.pending_meta_bytes[TableKind::Volumes as usize].clear();
        g.last_volumes = Some(next);
        Ok(true)
    }

    /// Loads cached volume sizes and seeds the diff cache.
    pub fn load_volume_sizes(&self) -> io::Result<HashMap<String, u64>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            self.reopen_for_read_locked(&mut g)?;
        }
        let out = match &g.db {
            DbHandle::None => return Ok(HashMap::new()),
            DbHandle::ReadOnly(ro) => read_u64_table_ro(ro, VOLUME_SIZES)?,
            DbHandle::ReadWrite(db, _) => read_u64_table(db, VOLUME_SIZES)?,
        };
        g.last_volume_sizes = Some(out.clone());
        Ok(out)
    }

    /// Atomically imports legacy volume sizes and marks `KEY_VOLUME_SIZES` in
    /// one durable transaction.
    pub fn migrate_volume_sizes(&self, sizes: &HashMap<String, u64>) -> io::Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.db.is_writable() && !g.io_reset {
            return Ok(());
        }
        self.run_write_with_retry(&mut g, |db, backend, _, _| {
            let tx = begin_immediate_write(db, backend)?;
            {
                let mut tbl = tx.open_table(VOLUME_SIZES).map_err(tbl_err_to_io)?;
                clear_u64_table(&mut tbl)?;
                for (k, v) in sizes {
                    tbl.insert(k.as_str(), *v).map_err(storage_err_to_io)?;
                }
                let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                meta.insert(KEY_VOLUME_SIZES, 1u64).map_err(storage_err_to_io)?;
            }
            tx.commit().map_err(commit_err_to_io)?;
            Ok(())
        })?;
        g.dirty_since_sync = false;
        g.set_migrated_flag(TableKind::VolumeSizes, true);
        g.last_volume_sizes = Some(sizes.clone());
        Ok(())
    }

    /// Saves cached volume sizes incrementally. Uses `Durability::Immediate`
    /// when setting `KEY_VOLUME_SIZES` for the first time, and `Durability::None`
    /// otherwise. Returns `Ok(true)` if a non-durable commit needs `kiri-sync`.
    pub fn save_volume_sizes(&self, sizes: &HashMap<String, u64>) -> io::Result<bool> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return Err(io::Error::other("state.db is closed"));
        }
        if g.migrated_flag(TableKind::VolumeSizes)
            && !g.pending_corrupt_db
            && !g.io_reset
            && !g.db.is_io_failed()
            && let Some(prev) = g.last_volume_sizes.as_ref()
            && prev == sizes
        {
            return Ok(false);
        }
        let mut used_immediate = false;
        self.run_write_with_retry(&mut g, |db, backend, inner, retrying| {
            let needs_marker = !inner.migrated_flag(TableKind::VolumeSizes);
            let durable_now = needs_marker || retrying;
            used_immediate = durable_now;
            let prev = inner.last_volume_sizes.as_ref();
            let tx = if durable_now {
                begin_immediate_write(db, backend)?
            } else {
                let mut tx = db.begin_write().map_err(tx_err_to_io)?;
                tx.set_durability(Durability::None).map_err(set_dur_err_to_io)?;
                tx
            };
            {
                let mut tbl = tx.open_table(VOLUME_SIZES).map_err(tbl_err_to_io)?;
                write_u64_diff(&mut tbl, prev, sizes)?;
                if needs_marker {
                    let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                    meta.insert(KEY_VOLUME_SIZES, 1u64).map_err(storage_err_to_io)?;
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            if durable_now {
                note_sync();
            }
            Ok(())
        })?;
        g.set_migrated_flag(TableKind::VolumeSizes, true);
        g.last_volume_sizes = Some(sizes.clone());
        if used_immediate {
            g.dirty_since_sync = false;
            Ok(false)
        } else {
            g.dirty_since_sync = true;
            Ok(true)
        }
    }

    /// Loads all user network records `(name, json_bytes)` and seeds the diff cache.
    pub fn load_networks(&self) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.io_reset && !g.closed {
            self.reopen_for_read_locked(&mut g)?;
        }
        let out = match &g.db {
            DbHandle::None => return Ok(Vec::new()),
            DbHandle::ReadOnly(ro) => read_bytes_table_ro(ro, NETWORKS)?,
            DbHandle::ReadWrite(db, _) => read_bytes_table(db, NETWORKS)?,
        };
        g.last_networks = Some(out.iter().cloned().collect());
        Ok(out)
    }

    /// Atomically imports legacy user networks, marks `KEY_NETWORKS`, and
    /// stores the legacy SHA-256 fingerprint + seen names in one durable transaction.
    pub fn migrate_networks(
        &self,
        entries: &[(String, Vec<u8>)],
        legacy_bytes: Option<&[u8]>,
        seen_names: &[String],
    ) -> io::Result<()> {
        let fp_key = fp_meta_key(KEY_NETWORKS);
        let ids_key = ids_meta_key(KEY_NETWORKS);
        let fp = legacy_fingerprint_bytes(legacy_bytes);
        let ids_enc = encode_legacy_ids(seen_names);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        {
            let slot = &mut g.pending_meta_bytes[TableKind::Networks as usize];
            slot.insert(fp_key, fp);
            slot.insert(ids_key, ids_enc);
        }
        if !g.db.is_writable() && !g.io_reset {
            return Ok(());
        }
        self.run_write_with_retry(&mut g, |db, backend, inner, _| {
            let tx = begin_immediate_write(db, backend)?;
            {
                let mut tbl = tx.open_table(NETWORKS).map_err(tbl_err_to_io)?;
                clear_bytes_table(&mut tbl)?;
                for (k, v) in entries {
                    tbl.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
                let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                meta.insert(KEY_NETWORKS, 1u64).map_err(storage_err_to_io)?;
                let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                for (k, v) in &inner.pending_meta_bytes[TableKind::Networks as usize] {
                    mb.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            Ok(())
        })?;
        g.dirty_since_sync = false;
        g.set_migrated_flag(TableKind::Networks, true);
        g.pending_meta_bytes[TableKind::Networks as usize].clear();
        g.last_networks = Some(entries.iter().cloned().collect());
        Ok(())
    }

    /// Saves user network records incrementally with immediate durability. Sets
    /// `KEY_NETWORKS` and flushes this table's pending `META_BYTES` in the same
    /// transaction.
    pub fn save_networks(&self, entries: &[(String, Vec<u8>)]) -> io::Result<bool> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return Err(io::Error::other("state.db is closed"));
        }
        let next: HashMap<String, Vec<u8>> = entries.iter().cloned().collect();
        if g.migrated_flag(TableKind::Networks)
            && !g.pending_corrupt_db
            && !g.io_reset
            && !g.db.is_io_failed()
            && g.pending_meta_bytes[TableKind::Networks as usize].is_empty()
            && g.preserved_unreadable.is_empty()
            && let Some(prev) = g.last_networks.as_ref()
            && *prev == next
        {
            return Ok(false);
        }
        self.run_write_with_retry(&mut g, |db, backend, inner, _| {
            let needs_marker = !inner.migrated_flag(TableKind::Networks);
            let pending_meta = &inner.pending_meta_bytes[TableKind::Networks as usize];
            let has_pending_meta = !pending_meta.is_empty();
            let prev = inner.last_networks.as_ref();
            let preserved = inner.preserved_keys_for(TableKind::Networks);
            let tx = begin_immediate_write(db, backend)?;
            {
                let mut tbl = tx.open_table(NETWORKS).map_err(tbl_err_to_io)?;
                write_bytes_diff(&mut tbl, prev, &next, &preserved)?;
                if needs_marker {
                    let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                    meta.insert(KEY_NETWORKS, 1u64).map_err(storage_err_to_io)?;
                }
                if has_pending_meta {
                    let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                    for (k, v) in pending_meta {
                        mb.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                    }
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            Ok(())
        })?;
        g.dirty_since_sync = false;
        g.set_migrated_flag(TableKind::Networks, true);
        g.pending_meta_bytes[TableKind::Networks as usize].clear();
        g.last_networks = Some(next);
        Ok(true)
    }

    /// Runs `fdatasync` for any header slot already published to the OS page
    /// cache by [`SaveDurability::PageCache`], without taking a `redb` write
    /// transaction or holding `StateDb::inner` across disk I/O.
    pub fn flush_slot_sync(&self) -> io::Result<bool> {
        let backend = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return Ok(false);
            }
            match &g.db {
                DbHandle::ReadWrite(_, backend) if backend.has_unsynced() || backend.is_io_failed() => {
                    Arc::clone(backend)
                }
                _ => return Ok(false),
            }
        };
        let synced = backend.flush_sync()?;
        if synced {
            note_sync();
        }
        Ok(synced)
    }

    /// Flushes all pending `Durability::None` commits and any unsynced
    /// `PageCache` header slot to physical disk (`fdatasync`). No-op if
    /// everything is already durable on disk.
    pub fn sync(&self) -> io::Result<bool> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return Ok(false);
        }
        if !g.dirty_since_sync {
            let backend = match &g.db {
                DbHandle::ReadWrite(_, backend) if backend.has_unsynced() || backend.is_io_failed() => {
                    Arc::clone(backend)
                }
                _ => return Ok(false),
            };
            drop(g);
            return match backend.flush_sync() {
                Ok(true) => {
                    note_sync();
                    Ok(true)
                }
                Ok(false) => Ok(false),
                Err(e) => {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if matches!(&g.db, DbHandle::ReadWrite(_, cur) if Arc::ptr_eq(cur, &backend)) {
                        g.reset_after_io_error();
                    }
                    Err(e)
                }
            };
        }
        let res = match &g.db {
            DbHandle::ReadWrite(db, backend) => (|| -> io::Result<()> {
                let tx = begin_immediate_write(db, backend)?;
                tx.commit().map_err(commit_err_to_io)?;
                note_sync();
                Ok(())
            })(),
            _ => return Ok(false),
        };
        match res {
            Ok(()) => {
                g.dirty_since_sync = false;
                Ok(true)
            }
            Err(e) => {
                if is_previous_io_err(&e) || is_latching_storage_io(&e) {
                    g.reset_after_io_error();
                }
                Err(e)
            }
        }
    }

    /// Atomically flushes any pending non-durable commits and unsynced
    /// `PageCache` header slot, marks `StateDb` permanently closed (so late
    /// saves cannot reopen it or re-acquire its file lock), and releases the
    /// underlying database handle.
    pub fn close(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.closed {
            return;
        }
        g.closed = true;
        if let DbHandle::ReadWrite(db, backend) = &g.db {
            if g.dirty_since_sync {
                let flush = begin_immediate_write(db, backend)
                    .and_then(|tx| tx.commit().map_err(commit_err_to_io));
                match flush {
                    Ok(()) => {
                        g.dirty_since_sync = false;
                    }
                    Err(e) => {
                        crate::diag::error!("final state.db flush on close failed", error = e);
                    }
                }
            } else if backend.has_unsynced()
                && let Err(e) = backend.flush_sync()
            {
                crate::diag::error!("final state.db flush on close failed", error = e);
            }
        }
        g.db.close_and_clear();
    }

    /// Reads the current persisted container records directly from `state.db`
    /// without mutating caches (used by tests to verify on-disk state).
    #[cfg(test)]
    pub fn read_containers_snapshot(&self) -> io::Result<Vec<(String, Vec<u8>)>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &g.db {
            DbHandle::None => Ok(Vec::new()),
            DbHandle::ReadOnly(ro) => read_bytes_table_ro(ro, CONTAINERS),
            DbHandle::ReadWrite(db, _) => read_bytes_table(db, CONTAINERS),
        }
    }

    /// Reads the current persisted volume sizes directly from `state.db`.
    #[cfg(test)]
    pub fn read_volume_sizes_snapshot(&self) -> io::Result<HashMap<String, u64>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &g.db {
            DbHandle::None => Ok(HashMap::new()),
            DbHandle::ReadOnly(ro) => read_u64_table_ro(ro, VOLUME_SIZES),
            DbHandle::ReadWrite(db, _) => read_u64_table(db, VOLUME_SIZES),
        }
    }

    /// Forces `io_reset = true` with a closed handle for testing reopen failure
    /// propagation in `read_records`.
    #[cfg(test)]
    pub fn force_io_reset_for_test(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.reset_after_io_error();
    }

    /// Injects raw bytes directly into a table (`containers`, `volumes`, or
    /// `networks`) for corruption/quarantine regression tests.
    #[cfg(test)]
    pub fn inject_raw_row_for_test(&self, kind: &str, key: &str, raw: &[u8]) -> io::Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.ensure_writable_locked(&mut g)?;
        let DbHandle::ReadWrite(db, backend) = &g.db else {
            return Err(io::Error::other("state.db is not open"));
        };
        let def = match kind {
            "containers" => CONTAINERS,
            "volumes" => VOLUMES,
            "networks" => NETWORKS,
            _ => return Err(io::Error::other("unknown table")),
        };
        let tx = begin_immediate_write(db, backend)?;
        {
            let mut tbl = tx.open_table(def).map_err(tbl_err_to_io)?;
            tbl.insert(key, raw).map_err(storage_err_to_io)?;
        }
        tx.commit().map_err(commit_err_to_io)?;
        g.clear_diff_caches();
        Ok(())
    }
}

fn table_kind_for_key(migration_key: &str) -> Option<TableKind> {
    match migration_key {
        KEY_CONTAINERS => Some(TableKind::Containers),
        KEY_VOLUMES => Some(TableKind::Volumes),
        KEY_VOLUME_SIZES => Some(TableKind::VolumeSizes),
        KEY_NETWORKS => Some(TableKind::Networks),
        _ => None,
    }
}

enum Revalidated {
    StillCorrupt,
    Repaired(RwDb),
    RepairedReadOnly(ReadOnlyDatabase, io::Error),
}

/// Re-checks `path` while holding the recovery lock. If RW open fails with a
/// deferrable error (for example a corrupt `0o400` file inside a writable
/// directory), falls back to a read-only check so true corruption still
/// recovers while non-corruption errors fail closed.
fn revalidate_corrupt_under_lock(path: &Path) -> io::Result<Revalidated> {
    match open_existing_rw_db(path) {
        Ok(db) => Ok(Revalidated::Repaired(db)),
        Err(e) if is_corrupt_db_error(&e) => Ok(Revalidated::StillCorrupt),
        Err(e) => {
            let ioe = db_err_to_io(e);
            if !is_deferrable_boot_err(&ioe) {
                return Err(ioe);
            }
            match Database::builder().set_check_integrity_on_open(true).open_read_only(path) {
                Ok(ro) => Ok(Revalidated::RepairedReadOnly(ro, ioe)),
                Err(ro_err) if is_corrupt_db_error(&ro_err) => Ok(Revalidated::StillCorrupt),
                Err(DatabaseError::RepairAborted) => Err(io::Error::new(
                    ioe.kind(),
                    format!("state.db needs crash recovery before it can be read, but storage is not writable ({ioe})"),
                )),
                Err(ro_err) => Err(db_err_to_io(ro_err)),
            }
        }
    }
}

/// Acquires an exclusive advisory lock on `<dir>/state.db.recover.lock` to
/// serialize corrupt-DB validation, backup, and atomic swap across concurrent
/// processes.
fn acquire_recovery_lock(db_path: &Path) -> io::Result<File> {
    let dir = db_path.parent().unwrap_or(Path::new("."));
    let name = db_path.file_name().and_then(|n| n.to_str()).unwrap_or(FILE_NAME);
    let lock_path = dir.join(format!("{name}.recover.lock"));
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    file.lock()?;
    Ok(file)
}

/// Removes leftover `state.db.<pid>.<seq>.init` files from an earlier
/// interrupted creation or corrupt recovery.
fn remove_stale_init_files(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let prefix = format!("{name}.");
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_name()
            .to_str()
            .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".init") && !n.contains(".corrupt-"))
        {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// Creates a brand-new `0o600` file for exclusive write/read (never follows
/// symlinks or overwrites an existing file).
fn create_private_rw(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Allocates a unique side `.init` file beside `path` with mode `0o600`.
fn create_init_file(path: &Path) -> io::Result<(PathBuf, File)> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(FILE_NAME);
    for _ in 0..64 {
        let init = dir.join(format!(
            "{name}.{}.{}.init",
            std::process::id(),
            FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match create_private_rw(&init) {
            Ok(f) => return Ok((init, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free temporary name beside state.db",
    ))
}

/// Opens an existing non-empty `state.db` read-write with
/// [`DeferredSyncBackend`] and, ONLY after open succeeds, strips group/other
/// permission bits (`mode & 0o600`) without ever broadening read-only
/// permissions.
fn open_existing_rw_db(path: &Path) -> Result<RwDb, DatabaseError> {
    let file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    if file.metadata()?.len() == 0 {
        return Err(StorageError::Corrupted("state.db is empty (0 bytes)".into()).into());
    }
    let backend = DeferredSyncBackend::new(file);
    let db = Database::builder()
        .set_check_integrity_on_open(true)
        .create_with_backend(SharedBackend(Arc::clone(&backend)))?;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            let tighter = mode & 0o600;
            if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(tighter)) {
                crate::diag::warn!("could not tighten state.db permissions", path = path.display(), error = e);
            }
        }
    }
    Ok((db, backend))
}

/// Builds a fully-initialized `0o600` database in a side `.init` file, closes
/// it cleanly, and publishes it at `path` without overwriting a database
/// created concurrently by another daemon.
fn create_and_publish_new_db(
    path: &Path,
    mark_all_migrated: bool,
    legacy_root: Option<&Path>,
) -> io::Result<RwDb> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let (init_path, file) = create_init_file(path)?;
    let built = (|| -> io::Result<()> {
        let db = Database::builder()
            .set_check_integrity_on_open(true)
            .create_with_backend(FileBackend::new(file))
            .map_err(db_err_to_io)?;
        init_schema(&db, mark_all_migrated, legacy_root)?;
        db.close().map_err(db_err_to_io)?;
        Ok(())
    })();
    if let Err(e) = built {
        let _ = fs::remove_file(&init_path);
        return Err(e);
    }

    match fs::hard_link(&init_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&init_path);
            kiri_image::jsonfile::sync_dir(dir);
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&init_path);
        }
        Err(e) if is_hardlink_unsupported(&e) => {
            if fs::symlink_metadata(path).is_ok() {
                let _ = fs::remove_file(&init_path);
            } else {
                if let Err(re) = fs::rename(&init_path, path) {
                    let _ = fs::remove_file(&init_path);
                    return Err(re);
                }
                kiri_image::jsonfile::sync_dir(dir);
            }
        }
        Err(e) => {
            let _ = fs::remove_file(&init_path);
            return Err(e);
        }
    }

    let (db, backend) = open_existing_rw_db(path).map_err(db_err_to_io)?;
    verify_and_init_tables(&db)?;
    Ok((db, backend))
}

/// Builds a fully-initialized, all-migrated `0o600` recovery database in a
/// side `.init` file and atomically renames it over the damaged `path` so
/// there is never an instant where `state.db` is missing or unmarked.
fn build_and_swap_recovery_db(path: &Path, root: &Path) -> io::Result<RwDb> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let (init_path, file) = create_init_file(path)?;
    let built = (|| -> io::Result<()> {
        let db = Database::builder()
            .set_check_integrity_on_open(true)
            .create_with_backend(FileBackend::new(file))
            .map_err(db_err_to_io)?;
        init_schema(&db, true, Some(root))?;
        db.close().map_err(db_err_to_io)?;
        Ok(())
    })();
    if let Err(e) = built {
        let _ = fs::remove_file(&init_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&init_path, path) {
        let _ = fs::remove_file(&init_path);
        return Err(e);
    }
    kiri_image::jsonfile::sync_dir(dir);
    open_existing_rw_db(path).map_err(db_err_to_io)
}

fn init_schema(db: &Database, mark_all_migrated: bool, legacy_root: Option<&Path>) -> io::Result<()> {
    let mut tx = db.begin_write().map_err(tx_err_to_io)?;
    tx.set_durability(Durability::Immediate).map_err(set_dur_err_to_io)?;
    {
        let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
        meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(storage_err_to_io)?;
        let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
        if mark_all_migrated {
            for k in ALL_MIGRATION_KEYS {
                meta.insert(k, 1u64).map_err(storage_err_to_io)?;
            }
            if let Some(root) = legacy_root {
                for (k, filename, id_field) in LEGACY_FILES {
                    let (fp, ids_enc) = match fs::read(root.join(filename)) {
                        Ok(bytes) => {
                            let fp = legacy_fingerprint_bytes(Some(&bytes));
                            let ids = extract_legacy_ids_from_bytes(&bytes, id_field);
                            (fp, encode_legacy_ids(&ids))
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => (Vec::new(), b"[]".to_vec()),
                        Err(e) => return Err(e),
                    };
                    let fp_key = fp_meta_key(k);
                    mb.insert(fp_key.as_str(), fp.as_slice()).map_err(storage_err_to_io)?;
                    if !id_field.is_empty() {
                        let ids_key = ids_meta_key(k);
                        mb.insert(ids_key.as_str(), ids_enc.as_slice()).map_err(storage_err_to_io)?;
                    }
                }
            }
        }
        let _ = tx.open_table(CONTAINERS).map_err(tbl_err_to_io)?;
        let _ = tx.open_table(VOLUMES).map_err(tbl_err_to_io)?;
        let _ = tx.open_table(VOLUME_SIZES).map_err(tbl_err_to_io)?;
        let _ = tx.open_table(NETWORKS).map_err(tbl_err_to_io)?;
    }
    tx.commit().map_err(commit_err_to_io)?;
    note_sync();
    Ok(())
}

fn verify_and_init_tables(db: &Database) -> io::Result<()> {
    let (schema, needs_tables) = {
        let tx = db.begin_read().map_err(tx_err_to_io)?;
        let schema = match tx.open_table(META) {
            Ok(meta) => meta.get(KEY_SCHEMA).map_err(storage_err_to_io)?.map(|v| v.value()),
            Err(TableError::TableDoesNotExist(_)) => None,
            Err(e) => return Err(tbl_err_to_io(e)),
        };
        let has_mb = tx.open_table(META_BYTES).is_ok();
        (schema, !has_mb)
    };
    if let Some(v) = schema
        && v > SCHEMA_VERSION
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("state.db schema version {v} is newer than this Kiri supports ({SCHEMA_VERSION})"),
        ));
    }
    if schema.is_none() || needs_tables {
        let mut tx = db.begin_write().map_err(tx_err_to_io)?;
        tx.set_durability(Durability::Immediate).map_err(set_dur_err_to_io)?;
        {
            let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
            if schema.is_none() {
                meta.insert(KEY_SCHEMA, SCHEMA_VERSION).map_err(storage_err_to_io)?;
            }
            let _ = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
            let _ = tx.open_table(CONTAINERS).map_err(tbl_err_to_io)?;
            let _ = tx.open_table(VOLUMES).map_err(tbl_err_to_io)?;
            let _ = tx.open_table(VOLUME_SIZES).map_err(tbl_err_to_io)?;
            let _ = tx.open_table(NETWORKS).map_err(tbl_err_to_io)?;
        }
        tx.commit().map_err(commit_err_to_io)?;
    }
    Ok(())
}

fn verify_schema_ro(ro: &ReadOnlyDatabase) -> io::Result<()> {
    let tx = ro.begin_read().map_err(tx_err_to_io)?;
    let schema = match tx.open_table(META) {
        Ok(meta) => meta.get(KEY_SCHEMA).map_err(storage_err_to_io)?.map(|v| v.value()),
        Err(TableError::TableDoesNotExist(_)) => None,
        Err(e) => return Err(tbl_err_to_io(e)),
    };
    if let Some(v) = schema
        && v > SCHEMA_VERSION
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("state.db schema version {v} is newer than this Kiri supports ({SCHEMA_VERSION})"),
        ));
    }
    Ok(())
}

fn read_migrated_flag(db: &Database, key: &str) -> io::Result<bool> {
    let tx = db.begin_read().map_err(tx_err_to_io)?;
    match tx.open_table(META) {
        Ok(meta) => Ok(meta.get(key).map_err(storage_err_to_io)?.is_some_and(|v| v.value() != 0)),
        Err(TableError::TableDoesNotExist(_)) => Ok(false),
        Err(e) => Err(tbl_err_to_io(e)),
    }
}

fn read_migrated_flag_ro(ro: &ReadOnlyDatabase, key: &str) -> io::Result<bool> {
    let tx = ro.begin_read().map_err(tx_err_to_io)?;
    match tx.open_table(META) {
        Ok(meta) => Ok(meta.get(key).map_err(storage_err_to_io)?.is_some_and(|v| v.value() != 0)),
        Err(TableError::TableDoesNotExist(_)) => Ok(false),
        Err(e) => Err(tbl_err_to_io(e)),
    }
}

fn read_migrated_flags(db: &Database) -> io::Result<[bool; 4]> {
    Ok([
        read_migrated_flag(db, KEY_CONTAINERS)?,
        read_migrated_flag(db, KEY_VOLUMES)?,
        read_migrated_flag(db, KEY_VOLUME_SIZES)?,
        read_migrated_flag(db, KEY_NETWORKS)?,
    ])
}

fn read_migrated_flags_ro(ro: &ReadOnlyDatabase) -> io::Result<[bool; 4]> {
    Ok([
        read_migrated_flag_ro(ro, KEY_CONTAINERS)?,
        read_migrated_flag_ro(ro, KEY_VOLUMES)?,
        read_migrated_flag_ro(ro, KEY_VOLUME_SIZES)?,
        read_migrated_flag_ro(ro, KEY_NETWORKS)?,
    ])
}

fn read_meta_bytes(db: &Database, key: &str) -> io::Result<Option<Vec<u8>>> {
    let tx = db.begin_read().map_err(tx_err_to_io)?;
    match tx.open_table(META_BYTES) {
        Ok(tbl) => Ok(tbl.get(key).map_err(storage_err_to_io)?.map(|v| v.value().to_vec())),
        Err(TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(tbl_err_to_io(e)),
    }
}

fn read_meta_bytes_ro(ro: &ReadOnlyDatabase, key: &str) -> io::Result<Option<Vec<u8>>> {
    let tx = ro.begin_read().map_err(tx_err_to_io)?;
    match tx.open_table(META_BYTES) {
        Ok(tbl) => Ok(tbl.get(key).map_err(storage_err_to_io)?.map(|v| v.value().to_vec())),
        Err(TableError::TableDoesNotExist(_)) => Ok(None),
        Err(e) => Err(tbl_err_to_io(e)),
    }
}

fn read_bytes_table(db: &Database, def: TableDefinition<&str, &[u8]>) -> io::Result<Vec<(String, Vec<u8>)>> {
    let tx = db.begin_read().map_err(tx_err_to_io)?;
    let tbl = match tx.open_table(def) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(e) => return Err(tbl_err_to_io(e)),
    };
    let mut out = Vec::new();
    for item in tbl.iter().map_err(storage_err_to_io)? {
        let (k, v) = item.map_err(storage_err_to_io)?;
        out.push((k.value().to_owned(), v.value().to_vec()));
    }
    Ok(out)
}

fn read_bytes_table_ro(ro: &ReadOnlyDatabase, def: TableDefinition<&str, &[u8]>) -> io::Result<Vec<(String, Vec<u8>)>> {
    let tx = ro.begin_read().map_err(tx_err_to_io)?;
    let tbl = match tx.open_table(def) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
        Err(e) => return Err(tbl_err_to_io(e)),
    };
    let mut out = Vec::new();
    for item in tbl.iter().map_err(storage_err_to_io)? {
        let (k, v) = item.map_err(storage_err_to_io)?;
        out.push((k.value().to_owned(), v.value().to_vec()));
    }
    Ok(out)
}

fn read_u64_table(db: &Database, def: TableDefinition<&str, u64>) -> io::Result<HashMap<String, u64>> {
    let tx = db.begin_read().map_err(tx_err_to_io)?;
    let tbl = match tx.open_table(def) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => return Ok(HashMap::new()),
        Err(e) => return Err(tbl_err_to_io(e)),
    };
    let mut out = HashMap::new();
    for item in tbl.iter().map_err(storage_err_to_io)? {
        let (k, v) = item.map_err(storage_err_to_io)?;
        out.insert(k.value().to_owned(), v.value());
    }
    Ok(out)
}

fn read_u64_table_ro(ro: &ReadOnlyDatabase, def: TableDefinition<&str, u64>) -> io::Result<HashMap<String, u64>> {
    let tx = ro.begin_read().map_err(tx_err_to_io)?;
    let tbl = match tx.open_table(def) {
        Ok(t) => t,
        Err(TableError::TableDoesNotExist(_)) => return Ok(HashMap::new()),
        Err(e) => return Err(tbl_err_to_io(e)),
    };
    let mut out = HashMap::new();
    for item in tbl.iter().map_err(storage_err_to_io)? {
        let (k, v) = item.map_err(storage_err_to_io)?;
        out.insert(k.value().to_owned(), v.value());
    }
    Ok(out)
}

fn clear_bytes_table(tbl: &mut redb::Table<'_, &str, &[u8]>) -> io::Result<()> {
    let keys: Vec<String> = tbl
        .iter()
        .map_err(storage_err_to_io)?
        .map(|r| r.map(|(k, _)| k.value().to_owned()))
        .collect::<Result<_, _>>()
        .map_err(storage_err_to_io)?;
    for k in keys {
        tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
    }
    Ok(())
}

fn clear_u64_table(tbl: &mut redb::Table<'_, &str, u64>) -> io::Result<()> {
    let keys: Vec<String> = tbl
        .iter()
        .map_err(storage_err_to_io)?
        .map(|r| r.map(|(k, _)| k.value().to_owned()))
        .collect::<Result<_, _>>()
        .map_err(storage_err_to_io)?;
    for k in keys {
        tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
    }
    Ok(())
}

fn write_bytes_diff(
    tbl: &mut redb::Table<'_, &str, &[u8]>,
    prev: Option<&HashMap<String, Vec<u8>>>,
    next: &HashMap<String, Vec<u8>>,
    preserved: &HashSet<String>,
) -> io::Result<()> {
    match prev {
        Some(prev_map) => {
            for k in prev_map.keys() {
                if !next.contains_key(k) && !preserved.contains(k) {
                    tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
                }
            }
            for (k, v) in next {
                if !preserved.contains(k) && prev_map.get(k) != Some(v) {
                    tbl.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
            }
        }
        None => {
            let existing: Vec<String> = tbl
                .iter()
                .map_err(storage_err_to_io)?
                .map(|r| r.map(|(k, _)| k.value().to_owned()))
                .collect::<Result<_, _>>()
                .map_err(storage_err_to_io)?;
            for k in existing {
                if !next.contains_key(&k) && !preserved.contains(&k) {
                    tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
                }
            }
            for (k, v) in next {
                if !preserved.contains(k) {
                    tbl.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
                }
            }
        }
    }
    Ok(())
}

fn write_u64_diff(
    tbl: &mut redb::Table<'_, &str, u64>,
    prev: Option<&HashMap<String, u64>>,
    next: &HashMap<String, u64>,
) -> io::Result<()> {
    match prev {
        Some(prev_map) => {
            for k in prev_map.keys() {
                if !next.contains_key(k) {
                    tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
                }
            }
            for (k, v) in next {
                if prev_map.get(k) != Some(v) {
                    tbl.insert(k.as_str(), *v).map_err(storage_err_to_io)?;
                }
            }
        }
        None => {
            let existing: Vec<String> = tbl
                .iter()
                .map_err(storage_err_to_io)?
                .map(|r| r.map(|(k, _)| k.value().to_owned()))
                .collect::<Result<_, _>>()
                .map_err(storage_err_to_io)?;
            for k in existing {
                if !next.contains_key(&k) {
                    tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
                }
            }
            for (k, v) in next {
                tbl.insert(k.as_str(), *v).map_err(storage_err_to_io)?;
            }
        }
    }
    Ok(())
}

/// Allocates and opens a unique `0o600` `state.db.corrupt-<seconds>-<seq>`
/// file beside `path` (matching `jsonfile::kept_copies`'s numeric oldest-first
/// ordering).
fn create_corrupt_copy_file(path: &Path) -> io::Result<(PathBuf, File)> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(FILE_NAME);
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    loop {
        let candidate = dir.join(format!(
            "{name}.corrupt-{secs}-{}",
            FILE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(dst) => return Ok((candidate, dst)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Streams a damaged `state.db` to a unique `0o600`
/// `state.db.corrupt-<seconds>-<seq>` copy in the same directory, syncs the
/// copy and its parent directory, and returns the copy path.
fn copy_corrupt_db(path: &Path) -> io::Result<PathBuf> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut src = File::open(path)?;
    let (candidate, mut dst) = create_corrupt_copy_file(path)?;
    if let Err(e) = io::copy(&mut src, &mut dst).and_then(|_| dst.sync_all()) {
        let _ = fs::remove_file(&candidate);
        return Err(e);
    }
    kiri_image::jsonfile::sync_dir(dir);
    Ok(candidate)
}

/// Writes an unreadable row's raw bytes to a `0o600`
/// `state.db.corrupt-<seconds>-<seq>` file beside `state.db`, syncs it and the
/// parent directory, and returns the copy path so the user can inspect and
/// remove it to clear damage protection.
fn write_corrupt_row_copy(path: &Path, kind: &str, key: &str, raw: &[u8]) -> io::Result<PathBuf> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let (candidate, mut dst) = create_corrupt_copy_file(path)?;
    let payload = serde_json::json!({
        "table": kind,
        "key": key,
        "raw_utf8": String::from_utf8_lossy(raw),
        "raw_bytes": raw,
    });
    let bytes = serde_json::to_vec_pretty(&payload).map_err(io::Error::other)?;
    if let Err(e) = dst.write_all(&bytes).and_then(|_| dst.sync_all()) {
        let _ = fs::remove_file(&candidate);
        return Err(e);
    }
    kiri_image::jsonfile::sync_dir(dir);
    Ok(candidate)
}

fn is_readonly_err(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem)
}

fn is_hardlink_unsupported(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied | io::ErrorKind::CrossesDevices
    ) || matches!(
        e.raw_os_error(),
        Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EXDEV | libc::EPERM | libc::EINVAL)
    )
}

fn is_deferrable_boot_err(e: &io::Error) -> bool {
    if is_readonly_err(e)
        || matches!(
            e.kind(),
            io::ErrorKind::StorageFull | io::ErrorKind::Unsupported | io::ErrorKind::ResourceBusy
        )
    {
        return true;
    }
    #[cfg(unix)]
    {
        matches!(
            e.raw_os_error(),
            Some(
                libc::ENOSPC
                    | libc::EDQUOT
                    | libc::EFBIG
                    | libc::EROFS
                    | libc::EACCES
                    | libc::EPERM
                    | libc::EOPNOTSUPP
                    | libc::ENOLCK
                    | libc::ENOSYS
            )
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// True ONLY for actual file corruption (`Corrupted`, `InvalidData`,
/// `UnexpectedEof`). Never matches `DatabaseError::RepairAborted`, which
/// `open_read_only` returns when an intact database merely needs writable
/// crash recovery.
fn is_corrupt_db_error(e: &DatabaseError) -> bool {
    match e {
        DatabaseError::Storage(StorageError::Corrupted(_)) => true,
        DatabaseError::Storage(StorageError::Io(ioe)) => {
            matches!(ioe.kind(), io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof)
        }
        _ => false,
    }
}

fn is_previous_io_err(e: &io::Error) -> bool {
    e.to_string().contains("Previous I/O error")
}

fn is_latching_storage_io(e: &io::Error) -> bool {
    e.raw_os_error().is_some()
        || matches!(
            e.kind(),
            io::ErrorKind::StorageFull
                | io::ErrorKind::WriteZero
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::ReadOnlyFilesystem
                | io::ErrorKind::Interrupted
        )
        || e.to_string().to_ascii_lowercase().contains("poisoned")
}

fn storage_err_to_io(e: StorageError) -> io::Error {
    match e {
        StorageError::Io(ioe) => ioe,
        StorageError::Unsupported => io::Error::new(io::ErrorKind::Unsupported, e.to_string()),
        other => io::Error::other(other.to_string()),
    }
}

fn db_err_to_io(e: DatabaseError) -> io::Error {
    match e {
        DatabaseError::Storage(s) => storage_err_to_io(s),
        other => io::Error::other(other.to_string()),
    }
}

fn tx_err_to_io(e: TransactionError) -> io::Error {
    match e {
        TransactionError::Storage(s) => storage_err_to_io(s),
        other => io::Error::other(other.to_string()),
    }
}

fn tbl_err_to_io(e: TableError) -> io::Error {
    match e {
        TableError::Storage(s) => storage_err_to_io(s),
        other => io::Error::other(other.to_string()),
    }
}

fn set_dur_err_to_io(e: redb::SetDurabilityError) -> io::Error {
    io::Error::other(e.to_string())
}

fn commit_err_to_io(e: CommitError) -> io::Error {
    match e {
        CommitError::Storage(s) => storage_err_to_io(s),
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt as _;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kiri-statedb-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn no_op_saves_skip_writes_and_incremental_diff_round_trips() {
        let dir = temp_dir("noop-diff");
        let db = StateDb::open(&dir).unwrap();

        let c1 = vec![
            ("id1".to_owned(), br#"{"id":"id1","n":1}"#.to_vec()),
            ("id2".to_owned(), br#"{"id":"id2","n":2}"#.to_vec()),
        ];
        db.migrate_containers(&c1, None, &["id1".into(), "id2".into()]).unwrap();
        assert!(db.is_migrated(KEY_CONTAINERS).unwrap());

        // Identical save is a no-op (zero writes, zero syncs).
        let syncs_before = syncs_here();
        assert_eq!(db.save_containers(&c1, SaveDurability::Deferred).unwrap(), SyncWake::None);
        assert_eq!(syncs_here(), syncs_before);

        // Updating an existing container's payload (same ID set) uses
        // Durability::None (no inline fsync) and signals the syncer.
        let c2 = vec![
            ("id1".to_owned(), br#"{"id":"id1","n":1}"#.to_vec()),
            ("id2".to_owned(), br#"{"id":"id2","n":99}"#.to_vec()),
        ];
        assert_eq!(
            db.save_containers(&c2, SaveDurability::Deferred).unwrap(),
            SyncWake::Debounced,
            "status update queues debounced syncer"
        );
        assert_eq!(syncs_here(), syncs_before, "status update must not fsync inline");
        assert!(db.sync().unwrap(), "sync flushes pending Durability::None commit");
        assert!(!db.sync().unwrap(), "second sync is a no-op");

        // Deferred saves use Durability::None (no inline fsync) and signal the
        // background syncer.
        let syncs_before_create = syncs_here();
        let c3 = vec![
            ("id2".to_owned(), br#"{"id":"id2","n":99}"#.to_vec()),
            ("id3".to_owned(), br#"{"id":"id3","n":3}"#.to_vec()),
        ];
        assert_eq!(
            db.save_containers(&c3, SaveDurability::Deferred).unwrap(),
            SyncWake::Debounced,
            "deferred save queues syncer"
        );
        assert_eq!(syncs_here(), syncs_before_create, "deferred save must not fsync inline");
        // An immediate save of the exact same snapshot while dirty_since_sync
        // is set MUST flush the pending Durability::None commit instead of
        // returning early without syncing.
        assert_eq!(
            db.save_containers(&c3, SaveDurability::Immediate).unwrap(),
            SyncWake::None,
            "immediate save of identical dirty snapshot flushes"
        );
        assert_eq!(syncs_here(), syncs_before_create + 1, "immediate save must flush prior deferred commit");
        assert!(!db.sync().unwrap(), "dirty_since_sync must be cleared after immediate flush");

        // PageCache saves publish to the OS page cache without blocking inline
        // on fdatasync, and wake the syncer immediately.
        let syncs_before_pc = syncs_here();
        let c3_pc = vec![
            ("id2".to_owned(), br#"{"id":"id2","n":99}"#.to_vec()),
            ("id3".to_owned(), br#"{"id":"id3","n":30}"#.to_vec()),
        ];
        assert_eq!(
            db.save_containers(&c3_pc, SaveDurability::PageCache).unwrap(),
            SyncWake::Immediate,
            "page-cache save requests immediate background fdatasync"
        );
        assert_eq!(syncs_here(), syncs_before_pc, "first page-cache save must not fsync inline");
        // A second back-to-back PageCache save before the syncer finishes MUST
        // flush the prior unsynced slot first so at most one slot is ever unsynced.
        let c3_pc2 = vec![
            ("id2".to_owned(), br#"{"id":"id2","n":99}"#.to_vec()),
            ("id3".to_owned(), br#"{"id":"id3","n":31}"#.to_vec()),
        ];
        assert_eq!(
            db.save_containers(&c3_pc2, SaveDurability::PageCache).unwrap(),
            SyncWake::Immediate
        );
        assert_eq!(
            syncs_here(),
            syncs_before_pc + 1,
            "back-to-back page-cache save must flush the prior unsynced slot first"
        );
        // flush_slot_sync completes the deferred fdatasync for the second slot.
        assert!(db.flush_slot_sync().unwrap(), "flush_slot_sync flushes unsynced slot");
        assert_eq!(syncs_here(), syncs_before_pc + 2);
        assert!(!db.flush_slot_sync().unwrap(), "second flush_slot_sync is a no-op");

        // Another deferred save is flushed by sync().
        let syncs_before_sync = syncs_here();
        let c3b = vec![
            ("id2".to_owned(), br#"{"id":"id2","n":100}"#.to_vec()),
            ("id3".to_owned(), br#"{"id":"id3","n":3}"#.to_vec()),
        ];
        assert_eq!(
            db.save_containers(&c3b, SaveDurability::Deferred).unwrap(),
            SyncWake::Debounced,
            "deferred save queues syncer"
        );
        assert_eq!(syncs_here(), syncs_before_sync, "deferred save must not fsync inline");
        assert!(db.sync().unwrap(), "sync flushes pending deferred commit");
        assert_eq!(syncs_here(), syncs_before_sync + 1);

        // `retry_corrupt_recovery` must not reuse a cached backup path that is a directory.
        let fake_dir = dir.join("state.db.corrupt-dir-test");
        fs::create_dir(&fake_dir).unwrap();
        {
            let mut g = db.inner.lock().unwrap();
            g.db = DbHandle::None;
            g.pending_corrupt_db = true;
            g.corrupt_copy_saved = Some(fake_dir.clone());
        }
        fs::write(dir.join(FILE_NAME), b"corrupt-state-db").unwrap();
        let recovered = db.retry_corrupt_recovery().unwrap().unwrap();
        assert_ne!(recovered, fake_dir, "cached directory must not be reused as a corrupt backup file");
        assert!(recovered.is_file(), "fresh corrupt backup must be a regular file");
        fs::remove_file(&recovered).unwrap();
        fs::remove_dir(&fake_dir).unwrap();
        // Re-seed containers into the recreated state.db before continuing.
        assert_eq!(db.save_containers(&c3b, SaveDurability::Immediate).unwrap(), SyncWake::None);

        // With `SaveDurability::Immediate` (no syncer), saves commit durably inline.
        let syncs_before_imm = syncs_here();
        let c4 = vec![
            ("id2".to_owned(), br#"{"id":"id2","n":99}"#.to_vec()),
            ("id3".to_owned(), br#"{"id":"id3","n":4}"#.to_vec()),
        ];
        assert_eq!(
            db.save_containers(&c4, SaveDurability::Immediate).unwrap(),
            SyncWake::None,
            "immediate save is already durable"
        );
        assert_eq!(syncs_here(), syncs_before_imm + 1, "immediate save synced inline");

        // Reopen and verify persisted state.
        db.close();
        drop(db);
        let db2 = StateDb::open(&dir).unwrap();
        let mut loaded = db2.load_containers().unwrap();
        loaded.sort();
        assert_eq!(loaded, c4);

        // Volumes, volume sizes, and networks round-trip.
        let vols = vec![("v1".to_owned(), br#"{"name":"v1"}"#.to_vec())];
        db2.migrate_volumes(&vols, None, &["v1".into()]).unwrap();
        assert!(!db2.save_volumes(&vols).unwrap());

        let mut sizes = HashMap::new();
        sizes.insert("v1".to_owned(), 4096);
        db2.migrate_volume_sizes(&sizes).unwrap();
        assert!(!db2.save_volume_sizes(&sizes).unwrap());
        sizes.insert("v1".to_owned(), 8192);
        assert!(db2.save_volume_sizes(&sizes).unwrap());
        assert!(db2.sync().unwrap());

        let nets = vec![("n1".to_owned(), br#"{"name":"n1"}"#.to_vec())];
        db2.migrate_networks(&nets, None, &["n1".into()]).unwrap();
        assert!(!db2.save_networks(&nets).unwrap());

        db2.close();
        drop(db2);
        let db3 = StateDb::open(&dir).unwrap();
        assert_eq!(db3.load_volumes().unwrap(), vols);
        assert_eq!(db3.load_volume_sizes().unwrap(), sizes);
        assert_eq!(db3.load_networks().unwrap(), nets);
        db3.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_empty_state_db_recovers_with_all_migrations_marked() {
        let dir = temp_dir("corrupt");
        let db_path = dir.join(FILE_NAME);

        // 0-byte state.db must be treated as corrupt and recovered.
        fs::write(&db_path, b"").unwrap();
        let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
        match outcome {
            OpenOutcome::RecoveredCorrupt { copy, .. } => {
                assert!(copy.exists());
                assert_eq!(fs::read(&copy).unwrap(), b"");
                assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
            }
            other => panic!("expected RecoveredCorrupt for 0-byte file, got {other:?}"),
        }
        for k in ALL_MIGRATION_KEYS {
            assert!(db.is_migrated(k).unwrap(), "{k} must be marked migrated after recovery");
        }
        assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
        db.close();
        drop(db);

        // Truncated/garbage state.db must also recover without panicking.
        fs::write(&db_path, b"not a redb file at all").unwrap();
        let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
        match outcome {
            OpenOutcome::RecoveredCorrupt { copy, .. } => {
                assert_eq!(fs::read(&copy).unwrap(), b"not a redb file at all");
                assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
            }
            other => panic!("expected RecoveredCorrupt for garbage file, got {other:?}"),
        }
        for k in ALL_MIGRATION_KEYS {
            assert!(db.is_migrated(k).unwrap());
        }
        db.close();
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn closed_state_db_cannot_be_reopened_by_late_saves() {
        let dir = temp_dir("closed-terminal");
        let db = StateDb::open(&dir).unwrap();
        db.migrate_containers(&[("c1".into(), b"{}".to_vec())], None, &["c1".into()]).unwrap();
        db.close();

        assert!(db.save_containers(&[("c2".into(), b"{}".to_vec())], SaveDurability::Immediate).is_err());
        assert!(db.save_volumes(&[("v1".into(), b"{}".to_vec())]).is_err());
        assert!(db.save_networks(&[("n1".into(), b"{}".to_vec())]).is_err());
        assert!(db.save_volume_sizes(&HashMap::from([("v1".into(), 1)])).is_err());
        assert!(!db.is_open(), "late saves must not reopen a closed StateDb");

        // A second handle can open immediately without DatabaseAlreadyOpen.
        let db2 = StateDb::open(&dir).unwrap();
        assert_eq!(db2.load_containers().unwrap().len(), 1);
        db2.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Runs in a child subprocess so changing `umask(0)` never interferes with
    /// parallel tests in the parent process. Also verifies `0o444` is never
    /// broadened to writable `0o600`.
    #[test]
    fn state_db_and_corrupt_copies_are_0600_even_under_permissive_umask() {
        if let Ok(target) = std::env::var("KIRI_STATEDB_UMASK_CHILD") {
            let dir = PathBuf::from(target);
            let db_path = dir.join(FILE_NAME);
            unsafe { libc::umask(0) };
            let db = StateDb::open(&dir).unwrap();
            assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
            db.close();
            drop(db);

            // Broaden permissions to 0o644 and verify RW reopen tightens to 0o600.
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
            let db = StateDb::open(&dir).unwrap();
            assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
            db.close();
            drop(db);

            // 0o444 (read-only, world-readable) must NOT be broadened to writable 0o600.
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
            if fs::OpenOptions::new().read(true).write(true).open(&db_path).is_err() {
                let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
                assert!(matches!(outcome, OpenOutcome::DeferredReadOnly(_)));
                assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o200, 0, "0o444 must stay non-writable");
                db.close();
                drop(db);
            }
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();

            // Corrupt copy is also created 0o600 under umask 0.
            fs::write(&db_path, b"corrupt-bytes").unwrap();
            let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
            let OpenOutcome::RecoveredCorrupt { copy, .. } = outcome else {
                panic!("expected RecoveredCorrupt");
            };
            assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
            db.close();
            return;
        }

        let dir = temp_dir("perms-0600");
        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg("daemon::statedb::tests::state_db_and_corrupt_copies_are_0600_even_under_permissive_umask")
            .arg("--nocapture")
            .env("KIRI_STATEDB_UMASK_CHILD", &dir)
            .status()
            .unwrap();
        let _ = fs::remove_dir_all(&dir);
        assert!(status.success(), "umask child failed: {status}");
    }

    #[test]
    fn stale_init_file_from_interrupted_first_boot_is_discarded_cleanly() {
        let dir = temp_dir("stale-init");
        let stale = dir.join("state.db.99999.0.init");
        fs::write(&stale, b"").unwrap();
        let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
        assert!(matches!(outcome, OpenOutcome::Clean), "got {outcome:?}");
        assert!(!stale.exists(), "stale .init file removed");
        for k in ALL_MIGRATION_KEYS {
            assert!(!db.is_migrated(k).unwrap(), "fresh boot must leave {k} unmigrated so legacy JSON imports");
        }
        db.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_readonly_state_db_loads_and_upgrades_when_writable() {
        let dir = temp_dir("ro-existing");
        let db_path = dir.join(FILE_NAME);
        let db = StateDb::open(&dir).unwrap();
        db.migrate_containers(&[("c1".into(), br#"{"id":"c1"}"#.to_vec())], None, &["c1".into()]).unwrap();
        db.migrate_volumes(&[("v1".into(), br#"{"name":"v1"}"#.to_vec())], None, &["v1".into()]).unwrap();
        db.close();
        drop(db);

        // Make the existing state.db read-only (0o400).
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
        if fs::OpenOptions::new().read(true).write(true).open(&db_path).is_ok() {
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
            let _ = fs::remove_dir_all(&dir);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }

        let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
        assert!(matches!(outcome, OpenOutcome::DeferredReadOnly(_)), "got {outcome:?}");
        assert!(db.is_open() && !db.is_writable());
        assert!(db.is_migrated(KEY_CONTAINERS).unwrap());
        assert_eq!(db.load_containers().unwrap().len(), 1);
        assert_eq!(db.load_volumes().unwrap().len(), 1);

        // Restore write permission: next save upgrades ReadOnly -> ReadWrite.
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        db.save_containers(
            &[
                ("c1".into(), br#"{"id":"c1"}"#.to_vec()),
                ("c2".into(), br#"{"id":"c2"}"#.to_vec()),
            ],
            SaveDurability::Immediate,
        )
        .unwrap();
        assert!(db.is_writable());
        db.close();
        drop(db);

        let db2 = StateDb::open(&dir).unwrap();
        assert_eq!(db2.load_containers().unwrap().len(), 2);
        db2.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// After an unclean SIGKILL, an intact `state.db` that is now `0o400`
    /// returns `RepairAborted` on `open_read_only`. Boot must refuse cleanly
    /// without treating it as corrupt or replacing it, and once writable all
    /// rows recover intact.
    #[test]
    fn sigkill_then_readonly_open_never_wipes_recoverable_state_db() {
        if let Ok(target) = std::env::var("KIRI_STATEDB_SIGKILL_RO_CHILD") {
            let dir = PathBuf::from(target);
            let db = StateDb::open(&dir).unwrap();
            db.migrate_containers(&[("alive".into(), br#"{"id":"alive"}"#.to_vec())], None, &["alive".into()]).unwrap();
            // Exit via SIGKILL while holding the open DB so redb needs crash recovery.
            unsafe { libc::kill(std::process::id() as libc::pid_t, libc::SIGKILL) };
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }

        let dir = temp_dir("sigkill-ro");
        let db_path = dir.join(FILE_NAME);
        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg("daemon::statedb::tests::sigkill_then_readonly_open_never_wipes_recoverable_state_db")
            .arg("--nocapture")
            .env("KIRI_STATEDB_SIGKILL_RO_CHILD", &dir)
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
        if fs::OpenOptions::new().read(true).write(true).open(&db_path).is_ok() {
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
            let _ = fs::remove_dir_all(&dir);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }

        let err = StateDb::open_for_boot(&dir).unwrap_err();
        assert!(
            err.to_string().contains("crash recovery") || is_readonly_err(&err),
            "expected refusal on unrecovered read-only DB, got {err}"
        );
        assert!(
            kiri_image::jsonfile::kept_copies(&db_path).unwrap().is_empty(),
            "recoverable DB must NOT be copied/replaced as corrupt"
        );

        // Restoring 0o600 lets redb auto-repair and recover the row intact.
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
        assert!(matches!(outcome, OpenOutcome::Clean), "got {outcome:?}");
        assert_eq!(db.load_containers().unwrap().len(), 1);
        db.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// An existing non-empty `state.db` that is `0o000` (unreadable) must fail
    /// `open_for_boot` instead of falling back to an empty deferred handle.
    #[test]
    fn existing_inaccessible_state_db_refuses_boot_instead_of_treating_as_absent() {
        let dir = temp_dir("inaccessible-0000");
        let db_path = dir.join(FILE_NAME);
        let db = StateDb::open(&dir).unwrap();
        db.migrate_containers(&[("c1".into(), br#"{"id":"c1"}"#.to_vec())], None, &["c1".into()]).unwrap();
        db.close();
        drop(db);

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&db_path).is_ok() {
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
            let _ = fs::remove_dir_all(&dir);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }

        assert!(StateDb::open_for_boot(&dir).is_err(), "0o000 existing state.db must refuse boot");

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
        assert!(matches!(outcome, OpenOutcome::Clean));
        assert_eq!(db.load_containers().unwrap().len(), 1);
        db.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A corrupt `0o400` `state.db` inside a writable directory must still
    /// recover cleanly (copying aside and swapping in a fresh `0o600` DB)
    /// rather than failing boot on revalidation `EACCES`.
    #[test]
    fn corrupt_0400_state_db_in_writable_dir_recovers_cleanly() {
        let dir = temp_dir("corrupt-0400");
        let db_path = dir.join(FILE_NAME);
        fs::write(&db_path, vec![0xABu8; 8192]).unwrap();
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
        if fs::OpenOptions::new().read(true).write(true).open(&db_path).is_ok() {
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
            let _ = fs::remove_dir_all(&dir);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }

        let (db, outcome) = StateDb::open_for_boot(&dir).unwrap();
        match outcome {
            OpenOutcome::RecoveredCorrupt { copy, .. } => {
                assert_eq!(fs::read(&copy).unwrap(), vec![0xABu8; 8192]);
                assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o600);
            }
            other => panic!("expected RecoveredCorrupt for corrupt 0o400 state.db, got {other:?}"),
        }
        assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
        for k in ALL_MIGRATION_KEYS {
            assert!(db.is_migrated(k).unwrap());
        }
        db.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Triggers a real `EFBIG` write failure via `RLIMIT_FSIZE` during a table
    /// migration while another table is already migrated on disk: verifies the
    /// already-migrated table still reports `is_migrated == true`, loads its
    /// existing row, and recovers cleanly once the limit is raised.
    #[test]
    fn recovers_after_real_io_error_without_losing_already_migrated_tables() {
        if let Ok(target) = std::env::var("KIRI_STATEDB_EFBIG_CHILD") {
            let dir = PathBuf::from(target);
            let db_path = dir.join(FILE_NAME);
            let db = StateDb::open(&dir).unwrap();
            db.migrate_containers(&[("keep".into(), br#"{"id":"keep"}"#.to_vec())], None, &["keep".into()]).unwrap();

            // Ignore SIGXFSZ so exceeding RLIMIT_FSIZE returns a real EFBIG I/O error.
            let cur_len = fs::metadata(&db_path).unwrap().len();
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let lim = libc::rlimit { rlim_cur: cur_len, rlim_max: libc::RLIM_INFINITY };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &lim), 0);
            }

            // Force a large network migration that exceeds RLIMIT_FSIZE -> real EFBIG!
            let big: Vec<(String, Vec<u8>)> = (0..64)
                .map(|i| (format!("net-{i}"), vec![b'x'; 8192]))
                .collect();
            let err = db.migrate_networks(&big, None, &[]).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EFBIG), "expected real EFBIG, got {err:?}");

            // Lift RLIMIT_FSIZE (simulating disk space freed) BEFORE checking
            // already-migrated containers and saving.
            unsafe {
                let lim = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &lim), 0);
            }

            // Already-migrated containers table must STILL report migrated and load `keep`!
            assert!(db.is_migrated(KEY_CONTAINERS).unwrap(), "already-migrated containers must stay migrated");
            assert_eq!(db.load_containers().unwrap().len(), 1);

            // Subsequent saves recover cleanly and persist both tables.
            db.save_containers(
                &[
                    ("keep".into(), br#"{"id":"keep"}"#.to_vec()),
                    ("after-efbig".into(), br#"{"id":"after-efbig"}"#.to_vec()),
                ],
                SaveDurability::Immediate,
            )
            .unwrap();
            db.close();
            return;
        }

        let dir = temp_dir("efbig-recovery");
        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg("daemon::statedb::tests::recovers_after_real_io_error_without_losing_already_migrated_tables")
            .arg("--nocapture")
            .env("KIRI_STATEDB_EFBIG_CHILD", &dir)
            .status()
            .unwrap();
        assert!(status.success(), "EFBIG child failed: {status}");

        let db = StateDb::open(&dir).unwrap();
        let mut loaded: Vec<String> = db.load_containers().unwrap().into_iter().map(|(k, _)| k).collect();
        loaded.sort();
        assert_eq!(loaded, vec!["after-efbig", "keep"]);
        db.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Triggers a real `EFBIG` write failure inside `flush_preserved_unreadable_locked`:
    /// verifies the flush itself returns `EFBIG`, leaves the row pending with
    /// exactly one exported corrupt copy, and lifting the limit recovers
    /// cleanly on the next save without wedging on `PreviousIo` or leaking
    /// duplicate `state.db.corrupt-*` files.
    #[test]
    fn quarantine_flush_io_error_recovers_without_wedging_or_duplicating_copies() {
        if let Ok(target) = std::env::var("KIRI_STATEDB_QFLUSH_EFBIG_CHILD") {
            let dir = PathBuf::from(target);
            let db_path = dir.join(FILE_NAME);
            let db = StateDb::open(&dir).unwrap();
            let seed: Vec<(String, Vec<u8>)> = (0..16)
                .map(|i| (format!("good-v-{i}"), format!("{{\"name\":\"good-v-{i}\"}}").into_bytes()))
                .collect();
            let seed_names: Vec<String> = seed.iter().map(|(k, _)| k.clone()).collect();
            db.migrate_volumes(&seed, None, &seed_names).unwrap();
            // Inject a small corrupt row so `write_corrupt_row_copy` stays tiny
            // (< cur_len) and succeeds while redb's delete commit hits EFBIG.
            db.inject_raw_row_for_test("volumes", "bad-v", b"{corrupt-v").unwrap();
            // Compact so the DB has no spare pages to absorb a delete commit
            // without extending the file past `cur_len`.
            {
                let mut g = db.inner.lock().unwrap();
                if let DbHandle::ReadWrite(ref mut inner_db, _) = g.db {
                    let _ = inner_db.compact(redb::CompactionMode::Balanced);
                }
            }
            db.close();
            drop(db);

            // Boot read-only so `quarantine_row` queues `bad-v` in `preserved_unreadable`.
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
            if fs::OpenOptions::new().read(true).write(true).open(&db_path).is_ok() {
                fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
                return;
            }
            let (db, _) = StateDb::open_for_boot(&dir).unwrap();
            let rows = db.load_volumes().unwrap();
            for (k, v) in rows {
                if k == "bad-v" {
                    db.quarantine_row("volumes", &k, &v);
                }
            }
            assert_eq!(db.preserved_unreadable_keys(), vec!["volumes:bad-v"]);

            // Restore 0o600, then cap RLIMIT_FSIZE at the compacted DB length
            // so `write_corrupt_row_copy` (~120 bytes) succeeds while redb's
            // delete transaction inside `flush_preserved_unreadable_locked`
            // must grow the file and hits real EFBIG.
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
            let cur_len = fs::metadata(&db_path).unwrap().len();
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let lim = libc::rlimit { rlim_cur: cur_len, rlim_max: libc::RLIM_INFINITY };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &lim), 0);
            }
            let err = db.save_volumes(&seed).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EFBIG), "flush delete tx must hit real EFBIG, got {err:?}");
            assert_eq!(db.preserved_unreadable_keys(), vec!["volumes:bad-v"], "row must remain pending after failed flush");
            assert_eq!(
                kiri_image::jsonfile::kept_copies(&db_path).unwrap().len(),
                1,
                "corrupt copy already written once before failed DB delete"
            );

            // A second failing attempt under the same limit must still NOT
            // leak a second corrupt copy.
            let err2 = db.save_volumes(&seed).unwrap_err();
            assert_eq!(err2.raw_os_error(), Some(libc::EFBIG), "second attempt must hit real EFBIG, not PreviousIo: {err2:?}");
            assert_eq!(kiri_image::jsonfile::kept_copies(&db_path).unwrap().len(), 1);

            // Lift RLIMIT_FSIZE: next save MUST recover cleanly (no PreviousIo
            // wedge) and reuse the single exported corrupt copy.
            unsafe {
                let lim = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &lim), 0);
            }
            let mut next = seed.clone();
            next.push(("after-flush-err".into(), br#"{"name":"after-flush-err"}"#.to_vec()));
            db.save_volumes(&next).unwrap();
            assert!(db.preserved_unreadable_keys().is_empty());
            assert_eq!(
                kiri_image::jsonfile::kept_copies(&db_path).unwrap().len(),
                1,
                "retry must reuse the single exported corrupt copy"
            );
            db.close();
            return;
        }

        let dir = temp_dir("qflush-efbig");
        let exe = std::env::current_exe().unwrap();
        let status = std::process::Command::new(exe)
            .arg("--exact")
            .arg("daemon::statedb::tests::quarantine_flush_io_error_recovers_without_wedging_or_duplicating_copies")
            .arg("--nocapture")
            .env("KIRI_STATEDB_QFLUSH_EFBIG_CHILD", &dir)
            .status()
            .unwrap();
        assert!(status.success(), "qflush child failed: {status}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Deferred corrupt recovery must not overwrite a live `state.db` that
    /// another writer has already repaired in the meantime.
    #[test]
    fn deferred_corrupt_recovery_refuses_to_overwrite_repaired_database() {
        let dir = temp_dir("concurrent-recovery");
        let db_path = dir.join(FILE_NAME);
        fs::write(&db_path, b"corrupt-original").unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        if fs::write(dir.join("probe"), b"").is_ok() {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            let _ = fs::remove_dir_all(&dir);
            eprintln!("skipped: permissions do not apply to this user");
            return;
        }

        // Writer A boots on corrupt DB in read-only dir -> CorruptUnsaved.
        let (writer_a, out_a) = StateDb::open_for_boot(&dir).unwrap();
        assert!(matches!(out_a, OpenOutcome::CorruptUnsaved { .. }));

        // Permissions restored; Writer B recovers and writes a volume.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let (writer_b, out_b) = StateDb::open_for_boot(&dir).unwrap();
        assert!(matches!(out_b, OpenOutcome::RecoveredCorrupt { .. }));
        writer_b.save_volumes(&[("from-b".into(), br#"{"name":"from-b"}"#.to_vec())]).unwrap();
        writer_b.close();
        drop(writer_b);

        // Writer A retries deferred recovery: MUST refuse to replace Writer B's DB!
        assert!(writer_a.retry_corrupt_recovery().is_err());
        writer_a.close();
        drop(writer_a);

        let verify = StateDb::open(&dir).unwrap();
        assert_eq!(verify.load_volumes().unwrap().len(), 1, "Writer B's volume must survive");
        verify.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Child-process helper for SIGKILL durability check: verifies that
    /// container creation and removal survive immediate `SIGKILL` after
    /// `SaveDurability::PageCache` (WITHOUT calling `sync()` or `fdatasync`),
    /// after `SaveDurability::Deferred` + `sync()`, and after
    /// `SaveDurability::Immediate`.
    #[test]
    fn container_save_survives_sigkill_after_sync_or_immediate() {
        if let Ok(mode) = std::env::var("KIRI_STATEDB_SIGKILL_MODE") {
            let dir = PathBuf::from(std::env::var("KIRI_STATEDB_SIGKILL_DIR").unwrap());
            let db = StateDb::open(&dir).unwrap();
            let mut rows = db.load_containers().unwrap();
            match mode.as_str() {
                "create-pagecache" => {
                    rows.push(("pc-ctr".into(), br#"{"id":"pc-ctr"}"#.to_vec()));
                    let before = syncs_here();
                    let wake = db.save_containers(&rows, SaveDurability::PageCache).unwrap();
                    assert_eq!(wake, SyncWake::Immediate, "page-cache create must defer fdatasync to syncer");
                    assert_eq!(syncs_here(), before, "page-cache create must not fsync inline");
                }
                "remove-pagecache" => {
                    rows.retain(|(k, _)| k != "pc-ctr");
                    let before = syncs_here();
                    let wake = db.save_containers(&rows, SaveDurability::PageCache).unwrap();
                    assert_eq!(wake, SyncWake::Immediate, "page-cache remove must defer fdatasync to syncer");
                    assert_eq!(syncs_here(), before, "page-cache remove must not fsync inline");
                }
                "create-syncer" => {
                    rows.push(("new-ctr".into(), br#"{"id":"new-ctr"}"#.to_vec()));
                    let wake = db.save_containers(&rows, SaveDurability::Deferred).unwrap();
                    assert_eq!(wake, SyncWake::Debounced, "create with deferred durability must queue syncer");
                    assert!(db.sync().unwrap(), "syncer flush must commit durably");
                }
                "remove-immediate" => {
                    rows.retain(|(k, _)| k != "old-ctr");
                    let wake = db.save_containers(&rows, SaveDurability::Immediate).unwrap();
                    assert_eq!(wake, SyncWake::None, "immediate save must commit durably");
                }
                other => panic!("unknown mode {other}"),
            }
            unsafe { libc::kill(std::process::id() as libc::pid_t, libc::SIGKILL) };
            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }

        let dir = temp_dir("sigkill");
        let db = StateDb::open(&dir).unwrap();
        // Pre-warm pages so the steady-state PageCache SIGKILL checks do not
        // trigger one-time initial file growth (which intentionally syncs).
        db.migrate_containers(
            &[
                ("old-ctr".into(), br#"{"id":"old-ctr"}"#.to_vec()),
                ("warmup".into(), vec![b'w'; 8192]),
            ],
            None,
            &["old-ctr".into()],
        )
        .unwrap();
        db.save_containers(
            &[("old-ctr".into(), br#"{"id":"old-ctr"}"#.to_vec())],
            SaveDurability::Immediate,
        )
        .unwrap();
        db.close();
        drop(db);

        let exe = std::env::current_exe().unwrap();
        let run_child = |mode: &str| {
            let status = std::process::Command::new(&exe)
                .arg("--exact")
                .arg("daemon::statedb::tests::container_save_survives_sigkill_after_sync_or_immediate")
                .arg("--nocapture")
                .env("KIRI_STATEDB_SIGKILL_DIR", &dir)
                .env("KIRI_STATEDB_SIGKILL_MODE", mode)
                .status()
                .unwrap();
            assert_eq!(status.signal(), Some(libc::SIGKILL));
        };

        // 1. PageCache create survives SIGKILL with zero inline fdatasync and no sync().
        run_child("create-pagecache");
        let db_pc1 = StateDb::open(&dir).unwrap();
        let mut loaded: Vec<String> = db_pc1.load_containers().unwrap().into_iter().map(|(k, _)| k).collect();
        loaded.sort();
        assert_eq!(loaded, vec!["old-ctr", "pc-ctr"]);
        db_pc1.close();
        drop(db_pc1);

        // 2. PageCache remove survives SIGKILL with zero inline fdatasync (no ghost resurrection).
        run_child("remove-pagecache");
        let db_pc2 = StateDb::open(&dir).unwrap();
        let loaded: Vec<String> = db_pc2.load_containers().unwrap().into_iter().map(|(k, _)| k).collect();
        assert_eq!(loaded, vec!["old-ctr"]);
        db_pc2.close();
        drop(db_pc2);

        // 3. Deferred + sync() survives SIGKILL.
        run_child("create-syncer");
        let db2 = StateDb::open(&dir).unwrap();
        let mut loaded: Vec<String> = db2.load_containers().unwrap().into_iter().map(|(k, _)| k).collect();
        loaded.sort();
        assert_eq!(loaded, vec!["new-ctr", "old-ctr"]);
        db2.close();
        drop(db2);

        // 4. Immediate remove survives SIGKILL.
        run_child("remove-immediate");
        let db3 = StateDb::open(&dir).unwrap();
        let loaded: Vec<String> = db3.load_containers().unwrap().into_iter().map(|(k, _)| k).collect();
        assert_eq!(loaded, vec!["new-ctr"]);
        db3.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deferred_backend_syncs_growth_blocks_post_commit_writes_and_latches_sync_errors() {
        let dir = temp_dir("deferred-backend-invariants");
        let db_path = dir.join(FILE_NAME);
        let db = StateDb::open(&dir).unwrap();
        let seed = vec![("c0".to_owned(), br#"{"id":"c0"}"#.to_vec())];
        db.migrate_containers(&seed, None, &["c0".into()]).unwrap();

        // 1. File growth during a PageCache commit MUST execute a physical
        //    sync so the new file size is durable before the header references
        //    pages beyond the old EOF.
        let initial_len = fs::metadata(&db_path).unwrap().len();
        let backend_ref = {
            let g = db.inner.lock().unwrap();
            let DbHandle::ReadWrite(_, b) = &g.db else { panic!("expected rw db") };
            Arc::clone(b)
        };
        let big_payload = vec![b'x'; 512 * 1024];
        let mut grown_rows = seed.clone();
        grown_rows.push(("big".to_owned(), big_payload));
        let phys_before_grow = backend_ref.physical_syncs.load(Ordering::Acquire);
        let wake = db.save_containers(&grown_rows, SaveDurability::PageCache).unwrap();
        assert_eq!(wake, SyncWake::Immediate);
        assert!(
            fs::metadata(&db_path).unwrap().len() > initial_len,
            "large PageCache write should grow state.db"
        );
        assert!(
            backend_ref.physical_syncs.load(Ordering::Acquire) > phys_before_grow,
            "file growth during PageCache commit must run a physical sync"
        );
        assert!(db.flush_slot_sync().unwrap(), "final header slot still flushes cleanly");

        // 1b. Explicitly exercise growth followed by sync_data() INSIDE an
        //     active DeferSyncGuard (as happens when redb grows during commit):
        //     the growth sync MUST execute physically while the following
        //     non-growth sync still defers.
        {
            let shared = SharedBackend(Arc::clone(&backend_ref));
            let before_len = shared.len().unwrap();
            let before_phys = backend_ref.physical_syncs.load(Ordering::Acquire);
            {
                let _defer = DeferSyncGuard::new(&backend_ref);
                shared.set_len(before_len + 4096).unwrap();
                shared.sync_data().unwrap();
                assert_eq!(
                    backend_ref.physical_syncs.load(Ordering::Acquire),
                    before_phys + 1,
                    "growth sync_data inside DeferSyncGuard must run physically"
                );
                assert!(!backend_ref.has_unsynced());
                shared.sync_data().unwrap();
                assert_eq!(
                    backend_ref.physical_syncs.load(Ordering::Acquire),
                    before_phys + 1,
                    "subsequent non-growth sync_data inside DeferSyncGuard must still defer"
                );
                assert!(backend_ref.has_unsynced());
            }
            assert!(db.flush_slot_sync().unwrap());
            shared.set_len(before_len).unwrap();
        }

        // 2. Direct StorageBackend::write outside DeferSyncGuard while a slot
        //    is unsynced MUST flush the unsynced slot first so freed pages from
        //    the prior slot cannot be overwritten before fdatasync completes.
        let mut rows2 = seed.clone();
        rows2.push(("c1".to_owned(), br#"{"id":"c1"}"#.to_vec()));
        let phys_before_pc = backend_ref.physical_syncs.load(Ordering::Acquire);
        assert_eq!(db.save_containers(&rows2, SaveDurability::PageCache).unwrap(), SyncWake::Immediate);
        assert_eq!(
            backend_ref.physical_syncs.load(Ordering::Acquire),
            phys_before_pc,
            "non-growing PageCache commit defers fdatasync"
        );
        {
            assert!(backend_ref.has_unsynced());
            let shared = SharedBackend(Arc::clone(&backend_ref));
            let file_len = shared.len().unwrap();
            let mut probe = [0u8; 4];
            shared.read(file_len - 4, &mut probe).unwrap();
            shared.write(file_len - 4, &probe).unwrap();
            assert!(!backend_ref.has_unsynced(), "write outside DeferSyncGuard must flush prior slot first");
            assert_eq!(backend_ref.physical_syncs.load(Ordering::Acquire), phys_before_pc + 1);
        }

        // 3. A failed background flush_slot_sync MUST permanently latch
        //    io_failed so write/set_len/sync_data/flush_sync all fail closed
        //    and StateDb::close leaves the on-disk bytes untouched.
        let mut rows3 = rows2.clone();
        rows3.push(("c2".to_owned(), br#"{"id":"c2"}"#.to_vec()));
        assert_eq!(db.save_containers(&rows3, SaveDurability::PageCache).unwrap(), SyncWake::Immediate);
        backend_ref.fail_next_sync.store(true, Ordering::Release);
        assert!(db.flush_slot_sync().is_err(), "injected sync failure must return Err");
        assert!(backend_ref.is_io_failed(), "failed physical sync must permanently latch io_failed");
        let shared = SharedBackend(Arc::clone(&backend_ref));
        let cur_len = shared.len().unwrap();
        assert!(shared.write(0, &[0u8; 4]).is_err(), "write must fail closed after io_failed");
        assert!(shared.set_len(cur_len + 4096).is_err(), "set_len must fail closed after io_failed");
        assert!(shared.sync_data().is_err(), "sync_data must fail closed after io_failed");
        assert!(backend_ref.flush_sync().is_err(), "flush_sync must fail closed after io_failed");

        // Closing after io_failed must leave state.db byte-for-byte unchanged
        // (no closing commit over the good slot) and release locks cleanly.
        let bytes_before_close = fs::read(&db_path).unwrap();
        db.close();
        drop(db);
        assert_eq!(
            fs::read(&db_path).unwrap(),
            bytes_before_close,
            "StateDb::close after io_failed must not write any bytes to state.db"
        );

        // 4. Retrying a PageCache or Deferred write after an io_failed latch
        //    reopens cleanly and commits with full inline fdatasync (never
        //    deferring the recovery write).
        let db2 = StateDb::open(&dir).unwrap();
        let mut rows4 = db2.load_containers().unwrap();
        rows4.push(("c3".to_owned(), br#"{"id":"c3"}"#.to_vec()));
        assert_eq!(db2.save_containers(&rows4, SaveDurability::PageCache).unwrap(), SyncWake::Immediate);
        {
            let g = db2.inner.lock().unwrap();
            let DbHandle::ReadWrite(_, b) = &g.db else { panic!("expected rw db") };
            b.fail_next_sync.store(true, Ordering::Release);
        }
        assert!(db2.flush_slot_sync().is_err());
        let mut rows5 = rows4.clone();
        rows5.push(("c4".to_owned(), br#"{"id":"c4"}"#.to_vec()));
        let syncs_before_retry = syncs_here();
        assert_eq!(
            db2.save_containers(&rows5, SaveDurability::PageCache).unwrap(),
            SyncWake::None,
            "retry after io_failed must commit with full inline fdatasync"
        );
        assert!(syncs_here() > syncs_before_retry, "retry must execute inline fdatasync");
        db2.close();
        let _ = fs::remove_dir_all(&dir);
    }
}
