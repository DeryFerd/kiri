//! Named, resumable content ingests: what containerd's `Content.Write`
//! writes into before a blob is committed (DESIGN.md 3.1).
//!
//! A client names its write with a ref (`layer-sha256:…`, any text). The
//! ref is never a path: an ingest lives at `<data>/tmp/ingest/<hex>` where
//! `<hex>` is sha256(namespace, NUL, ref), with a small JSON sidecar
//! beside it (`<hex>.json`: namespace, ref, expected digest, total, times).
//! The data is hashed as it is appended; after a restart the hash is
//! rebuilt by reading the partial file again, so a client can resume.
//!
//! One writer per ref at a time (a second gets `Unavailable`, which the Go
//! client retries). Limits (DESIGN.md 9.5): 64 ingests per namespace, 256
//! in all; a declared size or a write that would leave less than 1 GiB free
//! on the data disk is refused; an ingest nobody has written to for 10
//! minutes is aborted by the collector unless a lease holds it, and a
//! leased one after 24 hours.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};

/// Opens an existing regular ingest file without following symlinks, without
/// blocking on FIFOs, and refusing hardlinks (`nlink != 1`). Tightens mode to
/// `0600` via `fchmod` if group/other bits are set.
fn open_regular_nofollow(path: &Path, read: bool, write: bool, append: bool) -> io::Result<File> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    let mut opts = File::options();
    opts.read(read).write(write).append(append);
    let f = opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ingest path is not a regular file"));
    }
    if meta.nlink() != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ingest path has multiple links"));
    }
    // SAFETY: clearing O_NONBLOCK on an already-verified regular file descriptor.
    let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 && (flags & libc::O_NONBLOCK) != 0 {
        unsafe {
            let _ = libc::fcntl(f.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
    if (meta.mode() & 0o077) != 0 {
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(f)
}

/// Ensures the ingest staging directory exists as a real directory (not a
/// symlink) and is private (`0700`) via `O_DIRECTORY | O_NOFOLLOW` + `fchmod`.
fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let df = File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY).open(dir)?;
    let meta = df.metadata()?;
    if !meta.is_dir() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "ingest directory is not a directory"));
    }
    if (meta.mode() & 0o077) != 0 {
        df.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Returns true when an I/O error from opening/validating a staging file means
/// the file itself is confirmed missing or structurally unsafe (symlink, FIFO,
/// directory, hardlink), as opposed to a transient I/O error such as EMFILE.
fn is_confirmed_bad_file(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::InvalidData)
        || e.raw_os_error() == Some(libc::ELOOP)
        || e.raw_os_error() == Some(libc::EISDIR)
}

/// Feeds an already-open verified regular file from its current position to
/// `hasher`; returns the number of bytes read.
fn hash_reader(f: &mut File, hasher: &mut Sha256) -> io::Result<i64> {
    let mut buf = vec![0u8; 256 << 10];
    let mut n = 0i64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            return Ok(n);
        }
        hasher.update(&buf[..k]);
        n += k as i64;
    }
}

/// Feeds a verified regular ingest file to `hasher`; returns its length.
fn hash_file(path: &Path, hasher: &mut Sha256) -> io::Result<i64> {
    let mut f = open_regular_nofollow(path, true, false, false)?;
    hash_reader(&mut f, hasher)
}
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::meta::{self, Error, Nanos};

pub const MAX_PER_NAMESPACE: usize = 64;
pub const MAX_TOTAL: usize = 256;
/// Free space a write must leave on the data disk.
pub const FREE_FLOOR: u64 = 1 << 30;
/// An ingest left this long without a write is aborted (unless leased).
pub const IDLE: std::time::Duration = std::time::Duration::from_secs(10 * 60);
/// A leased ingest left this long without a write is aborted all the same,
/// so leases cannot hold the global cap forever (review 3 F8).
pub const LEASED_IDLE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
/// The longest ref accepted.
pub const MAX_REF: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Sidecar {
    namespace: String,
    r#ref: String,
    #[serde(default)]
    expected: String,
    #[serde(default)]
    total: i64,
    started: Nanos,
    updated: Nanos,
}

#[derive(Debug)]
struct Entry {
    side: Sidecar,
    offset: i64,
    hasher: Sha256,
    /// A writer has it open.
    locked: bool,
    /// Which writer: each `writer()` gets a new one, and a writer acts on
    /// the entry (and unlocks it) only while it is still its own. An abort
    /// or a commit followed by a new writer under the same ref leaves the
    /// old writer with nothing it can touch.
    generation: u64,
}

/// What `Content.Status` reports for one ingest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub r#ref: String,
    pub offset: i64,
    pub total: i64,
    pub expected: String,
    pub started: Nanos,
    pub updated: Nanos,
}

#[derive(Debug)]
pub struct Ingests {
    dir: PathBuf,
    table: Mutex<HashMap<String, Entry>>,
    /// Keys whose staging files hit a transient I/O error on startup; kept
    /// untouched by stray cleanup so recoverable partials are never deleted.
    preserved: std::collections::HashSet<String>,
    generations: std::sync::atomic::AtomicU64,
    tmp_seq: std::sync::atomic::AtomicU64,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Creates a new ingest file only this user can read or write (0600),
/// whatever the umask, as the store's own staging file is
/// (`Store::open_ingest_file`). A link or file already at `path` is refused.
fn create_private(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    File::options().write(true).create_new(true).mode(0o600).open(path)
}

fn key(ns: &str, r: &str) -> String {
    let mut h = Sha256::new();
    h.update(ns.as_bytes());
    h.update([0]);
    h.update(r.as_bytes());
    hex(&h.finalize())
}

pub fn validate_ref(r: &str) -> Result<(), Error> {
    if r.is_empty() {
        return Err(Error::Invalid("ref must not be empty".into()));
    }
    if r.len() > MAX_REF || r.chars().any(char::is_control) {
        return Err(Error::Invalid(format!("ref {:?}: longer than {MAX_REF} bytes or not printable", r.chars().take(60).collect::<String>())));
    }
    Ok(())
}

/// Bytes free for an unprivileged writer on the filesystem holding `dir`.
pub fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: statvfs fills the zeroed struct; the path is NUL-terminated.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    Some((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
}

fn room_for(dir: &Path, more: u64) -> Result<(), Error> {
    if let Some(free) = free_space(dir)
        && free < more.saturating_add(FREE_FLOOR)
    {
        return Err(Error::TooMany(format!("not enough disk space: {more} bytes would leave less than 1 GiB free")));
    }
    Ok(())
}

impl Ingests {
    /// The ingests under `<data>/tmp/ingest`, reloaded: a partial file is
    /// hashed again so its writer can go on where it stopped.
    pub fn open(data: &Path) -> io::Result<Arc<Ingests>> {
        let dir = data.join("tmp").join("ingest");
        ensure_private_dir(&dir)?;
        let mut table = HashMap::new();
        let mut preserved = std::collections::HashSet::new();
        for e in fs::read_dir(&dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(k) = name.strip_suffix(".json") else { continue };
            let data_file = dir.join(k);
            let mut side_file = match open_regular_nofollow(&e.path(), true, false, false) {
                Ok(f) => f,
                Err(err) if is_confirmed_bad_file(&err) => {
                    let _ = fs::remove_file(e.path());
                    let _ = fs::remove_file(&data_file);
                    continue;
                }
                Err(_) => {
                    // Transient I/O error: keep both files untouched for recovery.
                    preserved.insert(k.to_owned());
                    continue;
                }
            };
            let mut buf = Vec::new();
            if let Err(err) = side_file.read_to_end(&mut buf) {
                if is_confirmed_bad_file(&err) {
                    let _ = fs::remove_file(e.path());
                    let _ = fs::remove_file(&data_file);
                } else {
                    preserved.insert(k.to_owned());
                }
                continue;
            }
            let side: Option<Sidecar> = serde_json::from_slice(&buf).ok();
            let ok = side.as_ref().is_some_and(|s| key(&s.namespace, &s.r#ref) == k && meta::validate_namespace(&s.namespace).is_ok());
            let (Some(side), true) = (side, ok) else {
                let _ = fs::remove_file(e.path());
                let _ = fs::remove_file(&data_file);
                continue;
            };
            let mut hasher = Sha256::new();
            let offset = match hash_file(&data_file, &mut hasher) {
                Ok(n) => n,
                Err(err) if is_confirmed_bad_file(&err) => {
                    let _ = fs::remove_file(e.path());
                    let _ = fs::remove_file(&data_file);
                    continue;
                }
                Err(_) => {
                    preserved.insert(k.to_owned());
                    continue;
                }
            };
            table.insert(k.to_owned(), Entry { side, offset, hasher, locked: false, generation: 0 });
        }
        // Data files and leftover temps without a valid (or transiently preserved) sidecar are crash leftovers.
        for e in fs::read_dir(&dir)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let owned = name
                .strip_suffix(".json")
                .map_or_else(|| table.contains_key(&name) || preserved.contains(&name), |k| table.contains_key(k) || preserved.contains(k));
            if !owned {
                let _ = fs::remove_file(e.path());
            }
        }
        Ok(Arc::new(Ingests {
            dir,
            table: Mutex::new(table),
            preserved,
            generations: std::sync::atomic::AtomicU64::new(1),
            tmp_seq: std::sync::atomic::AtomicU64::new(1),
        }))
    }

    /// Ingests open now, in all namespaces.
    pub fn count(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write_sidecar_tmp(&self, k: &str, side: &Sidecar) -> io::Result<PathBuf> {
        let bytes = serde_json::to_vec(side).map_err(io::Error::other)?;
        let seq = self.tmp_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = self.dir.join(format!("{k}.json.{}.{seq}.tmp", std::process::id()));
        // A stale file or a link left at the temp path is never written through.
        let mut f = create_private(&tmp)?;
        if let Err(e) = f.write_all(&bytes) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        drop(f);
        Ok(tmp)
    }

    fn save(&self, k: &str, side: &Sidecar) -> io::Result<()> {
        let tmp = self.write_sidecar_tmp(k, side)?;
        if let Err(e) = fs::rename(&tmp, self.dir.join(format!("{k}.json"))) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }

    /// Saves `side` only if `generation` still owns `k`, so a stale or aborted
    /// writer can never overwrite a newer generation's sidecar.
    fn save_for_generation(&self, k: &str, generation: u64, side: &Sidecar) -> io::Result<()> {
        let tmp = self.write_sidecar_tmp(k, side)?;
        let t = self.lock();
        if !t.get(k).is_some_and(|e| e.locked && e.generation == generation) {
            drop(t);
            let _ = fs::remove_file(&tmp);
            return Ok(());
        }
        let res = fs::rename(&tmp, self.dir.join(format!("{k}.json")));
        drop(t);
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }

    fn status_of(e: &Entry) -> Status {
        Status { r#ref: e.side.r#ref.clone(), offset: e.offset, total: e.side.total, expected: e.side.expected.clone(), started: e.side.started, updated: e.side.updated }
    }

    pub fn status(&self, ns: &str, r: &str) -> Option<Status> {
        self.lock().get(&key(ns, r)).filter(|e| e.side.namespace == ns).map(Self::status_of)
    }

    pub fn list(&self, ns: &str) -> Vec<Status> {
        let mut v: Vec<Status> = self.lock().values().filter(|e| e.side.namespace == ns).map(Self::status_of).collect();
        v.sort_by(|a, b| a.r#ref.cmp(&b.r#ref));
        v
    }

    /// Opens (or resumes) the ingest `r` for writing.
    pub fn writer(self: &Arc<Self>, ns: &str, r: &str, total: i64, expected: &str) -> Result<Writer, Error> {
        validate_ref(r)?;
        if !expected.is_empty() {
            kiri_image::store::digest_hex(expected).map_err(|e| Error::Invalid(e.to_string()))?;
        }
        if total < 0 || total as u64 > kiri_image::oci::MAX_BLOB {
            return Err(Error::Invalid(format!("total {total} out of range")));
        }
        let k = key(ns, r);
        let generation = self.generations.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut t = self.lock();
        if let Some(e) = t.get_mut(&k) {
            if e.locked {
                return Err(Error::Unavailable(format!("ref {r} locked: unavailable")));
            }
            let path = self.dir.join(&k);
            // A sidecar an earlier Kiri left readable by others is made private
            // again via O_NOFOLLOW | O_NONBLOCK + fchmod (refusing symlinks,
            // FIFOs, directories, and hardlinks).
            let _ = open_regular_nofollow(&self.dir.join(format!("{k}.json")), true, false, false);
            // Resume the verified regular data file while still holding the
            // table lock so abort or another writer cannot race with us.
            // Re-hash existing non-empty bytes from offset 0 so a same-length
            // replacement on disk cannot slip past commit under the old digest.
            let file = match open_regular_nofollow(&path, true, true, true) {
                Ok(mut f) => {
                    let len = f.metadata()?.len();
                    if len != e.offset as u64 {
                        return Err(Error::Io(format!("ingest {r} partial data length mismatch (on disk {len}, expected {})", e.offset)));
                    }
                    if e.offset > 0 {
                        f.seek(io::SeekFrom::Start(0))?;
                        let mut rehash = Sha256::new();
                        let read_len = hash_reader(&mut f, &mut rehash)?;
                        if read_len != e.offset || rehash.finalize() != e.hasher.clone().finalize() {
                            return Err(Error::Io(format!("ingest {r} partial data was modified on disk")));
                        }
                    }
                    f
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound && e.offset == 0 => create_private(&path)?,
                Err(err) => return Err(err.into()),
            };
            e.locked = true;
            e.generation = generation;
            if total > 0 {
                e.side.total = total;
            }
            if !expected.is_empty() {
                e.side.expected = expected.to_owned();
            }
            let side = e.side.clone();
            return Ok(Writer { ingests: self.clone(), key: k, generation, file: Some(file), r#ref: r.to_owned(), _side: side });
        }
        let mine = t.values().filter(|e| e.side.namespace == ns).count();
        if mine >= MAX_PER_NAMESPACE || t.len() >= MAX_TOTAL {
            return Err(Error::TooMany(format!("too many content writes in progress ({mine} in this namespace, {} in all; at most {MAX_PER_NAMESPACE} and {MAX_TOTAL})", t.len())));
        }
        room_for(&self.dir, total.max(0) as u64)?;
        let now = meta::now();
        let side = Sidecar { namespace: ns.to_owned(), r#ref: r.to_owned(), expected: expected.to_owned(), total, started: now, updated: now };
        // A new file, never one an earlier writer of this ref may still hold.
        let _ = fs::remove_file(self.dir.join(&k));
        let file = create_private(&self.dir.join(&k))?;
        if let Err(e) = self.save(&k, &side) {
            let _ = fs::remove_file(self.dir.join(&k));
            return Err(e.into());
        }
        t.insert(k.clone(), Entry { side: side.clone(), offset: 0, hasher: Sha256::new(), locked: true, generation });
        Ok(Writer { ingests: self.clone(), key: k, generation, file: Some(file), r#ref: r.to_owned(), _side: side })
    }

    /// Unlocks `k` if writer `generation` still holds it.
    fn unlock(&self, k: &str, generation: u64) {
        if let Some(e) = self.lock().get_mut(k).filter(|e| e.generation == generation) {
            e.locked = false;
        }
    }

    fn unlink_key(&self, k: &str) {
        let _ = fs::remove_file(self.dir.join(k));
        let _ = fs::remove_file(self.dir.join(format!("{k}.json")));
    }

    /// `Content.Abort`. A writer still holding it fails on its next write.
    /// Selection, table removal, and file unlink all run under a single lock so
    /// a concurrent writer cannot recreate the same ref in between.
    pub fn abort(&self, ns: &str, r: &str) -> Result<(), Error> {
        let k = key(ns, r);
        let mut t = self.lock();
        if !t.get(&k).is_some_and(|e| e.side.namespace == ns) {
            return Err(Error::NotFound(format!("ingest {r}: not found")));
        }
        t.remove(&k);
        self.unlink_key(&k);
        Ok(())
    }

    /// Aborts ingests idle for longer than [`IDLE`] that no writer holds
    /// and `keep` (leased ingests) does not name. Returns how many went.
    /// Selection, removal, unlinking, and stray cleanup all run under one lock
    /// so a concurrently resumed or recreated ingest is never removed.
    pub fn sweep(&self, keep: &dyn Fn(&str, &str) -> bool, now: Nanos) -> usize {
        let (idle, leased_idle) = (IDLE.as_nanos() as u64, LEASED_IDLE.as_nanos() as u64);
        let mut t = self.lock();
        let gone: Vec<String> = t
            .iter()
            .filter(|(_, e)| {
                let quiet = now.saturating_sub(e.side.updated);
                !e.locked && quiet > idle && (quiet > leased_idle || !keep(&e.side.namespace, &e.side.r#ref))
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            t.remove(k);
            self.unlink_key(k);
        }
        self.remove_strays_locked(&t);
        gone.len()
    }

    /// Removes files in the ingest directory that no ingest owns: a data
    /// file or sidecar left by a writer that lost a race, or a sidecar a
    /// late write saved after its ingest was aborted. Runs under the table lock,
    /// so a writer being opened is never seen half made.
    fn remove_strays_locked(&self, t: &HashMap<String, Entry>) {
        let Ok(dir) = fs::read_dir(&self.dir) else { return };
        for e in dir.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let k = name.split_once(".json").map(|(k, _)| k).unwrap_or(&name);
            if !t.contains_key(k) && !self.preserved.contains(k) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// One writer's hold on an ingest; dropping it lets another writer in.
#[derive(Debug)]
pub struct Writer {
    ingests: Arc<Ingests>,
    key: String,
    generation: u64,
    file: Option<File>,
    pub r#ref: String,
    _side: Sidecar,
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.ingests.unlock(&self.key, self.generation);
    }
}

impl Writer {
    fn entry<T>(&self, f: impl FnOnce(&mut Entry) -> T) -> Result<T, Error> {
        let mut t = self.ingests.lock();
        let e = t
            .get_mut(&self.key)
            .filter(|e| e.locked && e.generation == self.generation)
            .ok_or_else(|| Error::NotFound(format!("ingest {}: aborted", self.r#ref)))?;
        Ok(f(e))
    }

    pub fn status(&self) -> Result<Status, Error> {
        self.entry(|e| Ingests::status_of(e))
    }

    /// The digest of what has been written so far.
    pub fn digest(&self) -> Result<String, Error> {
        self.entry(|e| format!("sha256:{}", hex(&e.hasher.clone().finalize())))
    }

    pub fn set_total(&self, total: i64) -> Result<(), Error> {
        if total < 0 || total as u64 > kiri_image::oci::MAX_BLOB {
            return Err(Error::Invalid(format!("total {total} out of range")));
        }
        self.entry(|e| e.side.total = total)
    }

    /// Back to nothing written (`offset = 0` on a write).
    pub fn truncate(&mut self) -> Result<(), Error> {
        // Still this writer's, before the file is touched.
        self.entry(|_| ())?;
        let f = self.file.as_mut().ok_or_else(|| Error::Io("closed".into()))?;
        f.set_len(0)?;
        f.seek(io::SeekFrom::Start(0))?;
        self.entry(|e| {
            e.offset = 0;
            e.hasher = Sha256::new();
            e.side.updated = meta::now();
        })
    }

    /// Appends `data`. Refused past a declared total or into the last GiB.
    pub fn write(&mut self, data: &[u8]) -> Result<(), Error> {
        let (offset, total) = self.entry(|e| (e.offset, e.side.total))?;
        if total > 0 && offset + data.len() as i64 > total {
            return Err(Error::Invalid(format!("write of {} bytes at {offset} goes past the declared size {total}", data.len())));
        }
        if offset as u64 + data.len() as u64 > kiri_image::oci::MAX_BLOB {
            return Err(Error::Invalid("content too large".into()));
        }
        room_for(&self.ingests.dir, data.len() as u64)?;
        let f = self.file.as_mut().ok_or_else(|| Error::Io("closed".into()))?;
        f.write_all(data)?;
        let side = self.entry(|e| {
            e.offset += data.len() as i64;
            e.hasher.update(data);
            e.side.updated = meta::now();
            e.side.clone()
        })?;
        // The sidecar's time matters for idle aborts; once a second is plenty.
        if side.updated.saturating_sub(self._side.updated) > 1_000_000_000 {
            let _ = self.ingests.save_for_generation(&self.key, self.generation, &side);
            self._side = side;
        }
        Ok(())
    }

    /// Verifies size and digest, then moves the data into the blob store.
    /// Returns (digest, size). On a mismatch the ingest stays, for the
    /// client to truncate or abort.
    pub fn commit(mut self, store: &kiri_image::Store, total: i64, expected: &str) -> Result<(String, i64), Error> {
        let (offset, digest, want_total, want) = self.entry(|e| (e.offset, format!("sha256:{}", hex(&e.hasher.clone().finalize())), e.side.total, e.side.expected.clone()))?;
        let total = if total > 0 { total } else { want_total };
        let expected = if expected.is_empty() { want } else { expected.to_owned() };
        if total > 0 && total != offset {
            return Err(Error::Precondition(format!("unexpected commit size {offset}, expected {total}: failed precondition")));
        }
        if !expected.is_empty() && expected != digest {
            return Err(Error::Precondition(format!("unexpected commit digest {digest}, expected {expected}: failed precondition")));
        }
        let f = self.file.take().ok_or_else(|| Error::Io("closed".into()))?;
        f.sync_all()?;
        let dest = store.blob_path(&digest).map_err(|e| Error::Invalid(e.to_string()))?;
        let src = self.ingests.dir.join(&self.key);
        // Under the table lock and only while the entry is still this
        // writer's: an abort and a new writer under the same ref would have
        // put another writer's file at `src`. Keep `f` open so `fchmod` acts
        // on the verified inode rather than following a swapped path.
        let mut t = self.ingests.lock();
        if !t.get(&self.key).is_some_and(|e| e.locked && e.generation == self.generation) {
            return Err(Error::NotFound(format!("ingest {}: aborted", self.r#ref)));
        }
        if fs::metadata(&dest).is_ok_and(|m| m.len() == offset as u64) {
            // Another writer (two imports of one tar) committed the same
            // blob first: this copy is not needed, and nothing else
            // would ever remove it.
            store.touch(&digest);
            drop(f);
            let _ = fs::remove_file(&src);
        } else {
            // Verify `src` still names the exact single-link inode we wrote
            // and synced, then mark it read-only via `fchmod` before renaming.
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let f_meta = f.metadata()?;
            let src_meta = fs::symlink_metadata(&src)?;
            if !src_meta.is_file() || f_meta.dev() != src_meta.dev() || f_meta.ino() != src_meta.ino() || f_meta.nlink() != 1 || f_meta.len() != offset as u64 {
                return Err(Error::Io("ingest staging file was replaced before commit".into()));
            }
            f.set_permissions(fs::Permissions::from_mode(0o444))?;
            fs::rename(&src, &dest)?;
            drop(f);
        }
        t.remove(&self.key);
        let _ = fs::remove_file(self.ingests.dir.join(format!("{}.json", self.key)));
        drop(t);
        Ok((digest, offset))
    }

    /// Reads back what was written (tests).
    #[cfg(test)]
    fn contents(&self) -> Vec<u8> {
        let mut v = Vec::new();
        File::open(self.ingests.dir.join(&self.key)).unwrap().read_to_end(&mut v).unwrap();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-ingest-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn write_resume_and_commit() {
        let d = scratch("commit");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let data = b"hello content";
        let digest = kiri_image::store::sha256_digest(data);
        let mut w = ing.writer("default", "layer-x", data.len() as i64, &digest).unwrap();
        assert!(matches!(ing.writer("default", "layer-x", 0, ""), Err(Error::Unavailable(_))), "one writer per ref");
        w.write(&data[..5]).unwrap();
        assert_eq!(w.contents(), b"hello");
        drop(w);
        // A restart: the hash is rebuilt from the file.
        drop(ing);
        let ing = Ingests::open(&d).unwrap();
        assert_eq!(ing.status("default", "layer-x").unwrap().offset, 5);
        assert!(ing.status("other", "layer-x").is_none(), "namespaces apart");
        let mut w = ing.writer("default", "layer-x", 0, "").unwrap();
        assert!(w.write(b" content and more").is_err(), "past the declared size");
        w.write(&data[5..]).unwrap();
        let (got, size) = w.commit(&store, 0, "").unwrap();
        assert_eq!((got.as_str(), size), (digest.as_str(), data.len() as i64));
        assert!(store.has_blob(&digest, data.len() as u64));
        assert!(ing.status("default", "layer-x").is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_wrong_digest_or_size_does_not_commit() {
        let d = scratch("bad");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let mut w = ing.writer("default", "r", 0, "").unwrap();
        w.write(b"abc").unwrap();
        let other = kiri_image::store::sha256_digest(b"xyz");
        let w = match w.commit(&store, 0, &other) {
            Err(Error::Precondition(_)) => ing.writer("default", "r", 0, "").unwrap(),
            r => panic!("{r:?}"),
        };
        assert!(matches!(w.commit(&store, 4, ""), Err(Error::Precondition(_))));
        assert!(store.blobs().unwrap().is_empty());
        ing.abort("default", "r").unwrap();
        assert!(matches!(ing.abort("default", "r"), Err(Error::NotFound(_))));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refs_are_never_paths_and_counts_are_capped() {
        let d = scratch("caps");
        let ing = Ingests::open(&d).unwrap();
        for r in ["../../etc/passwd", "/abs", "a/../../b", "..", "x\0y"] {
            match ing.writer("default", r, 0, "") {
                Ok(w) => {
                    // Any text is a ref; it only ever names a hashed file.
                    let files: Vec<String> = fs::read_dir(d.join("tmp/ingest")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
                    assert!(files.iter().all(|f| f.trim_end_matches(".json").len() == 64 && !f.contains('/')), "{files:?}");
                    drop(w);
                    ing.abort("default", r).unwrap();
                }
                Err(e) => assert!(matches!(e, Error::Invalid(_)), "{r:?}: {e:?}"),
            }
        }
        assert!(ing.writer("default", &"r".repeat(MAX_REF + 1), 0, "").is_err());
        assert!(ing.writer("default", "r", 0, "sha256:../x").is_err());
        assert!(matches!(ing.writer("default", "huge", 1 << 50, ""), Err(Error::Invalid(_) | Error::TooMany(_))));
        let held: Vec<Writer> = (0..MAX_PER_NAMESPACE).map(|i| ing.writer("default", &format!("w{i}"), 0, "").unwrap()).collect();
        assert!(matches!(ing.writer("default", "one-more", 0, ""), Err(Error::TooMany(_))));
        assert!(ing.writer("other", "fine", 0, "").is_ok());
        drop(held);
        assert_eq!(ing.sweep(&|_, _| false, meta::now()), 0, "not idle yet");
        assert_eq!(ing.sweep(&|_, r| r == "w0", meta::now() + IDLE.as_nanos() as u64 + 1), MAX_PER_NAMESPACE, "idle ones go, the leased one stays");
        assert!(ing.status("default", "w0").is_some());
        assert_eq!(ing.sweep(&|_, r| r == "w0", meta::now() + LEASED_IDLE.as_nanos() as u64 + 1), 1, "a lease holds an idle ingest for ever");
        assert!(ing.status("default", "w0").is_none());
        fs::remove_dir_all(&d).unwrap();
    }
    fn files(d: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(d.join("tmp/ingest")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    #[test]
    fn a_second_copy_of_a_committed_blob_leaves_no_file() {
        // Gate 3: two imports of one tar each wrote the same blob under
        // their own ref; the one that committed second kept its data file
        // in tmp/ingest with no sidecar, which only a restart removed.
        let d = scratch("dup");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let data = b"one layer, imported twice";
        let digest = kiri_image::store::sha256_digest(data);
        let mut a = ing.writer("default", "import-a", 0, &digest).unwrap();
        let mut b = ing.writer("default", "import-b", 0, &digest).unwrap();
        a.write(data).unwrap();
        b.write(data).unwrap();
        a.commit(&store, 0, "").unwrap();
        b.commit(&store, 0, "").unwrap();
        assert!(store.has_blob(&digest, data.len() as u64));
        assert_eq!(files(&d), Vec::<String>::new(), "an ingest file outlived its commit");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_sweep_removes_files_no_ingest_owns() {
        let d = scratch("strays");
        let ing = Ingests::open(&d).unwrap();
        let mut live = ing.writer("default", "live", 0, "").unwrap();
        live.write(b"kept").unwrap();
        let dir = d.join("tmp/ingest");
        let stray = "ab".repeat(32);
        fs::write(dir.join(&stray), b"left over").unwrap();
        fs::write(dir.join(format!("{stray}.json")), b"{}").unwrap();
        fs::write(dir.join(format!("{stray}.json.tmp")), b"{}").unwrap();
        assert_eq!(ing.sweep(&|_, _| false, meta::now()), 0);
        let k = key("default", "live");
        assert_eq!(files(&d), vec![k.clone(), format!("{k}.json")], "strays stay or the live ingest went");
        live.write(b" and more").unwrap();
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_aborted_or_finished_writer_cannot_reach_another_writers_ingest() {
        // Review 3 F2: abort under a live writer, whose drop then unlocked
        // the next writer's entry, let two writers share one ingest file; once
        // one committed it, the other rewrote the verified blob.
        let d = scratch("race");
        let store = kiri_image::Store::open(&d).unwrap();
        let ing = Ingests::open(&d).unwrap();
        let real = b"the real layer bytes";
        let t = kiri_image::store::sha256_digest(real);
        let mut a = ing.writer("default", "R", 0, "").unwrap();
        let _ = ing.abort("default", "R");
        let c = ing.writer("default", "R", 0, "").ok();
        // The aborted writer is dead: it touches nothing any more.
        assert!(a.write(b"x").is_err() && a.truncate().is_err(), "an aborted writer still writes");
        drop(a);
        let dd = ing.writer("default", "R", 0, "").ok();
        assert!(!(c.is_some() && dd.is_some()), "two writers hold one ingest");
        let (Some(mut c), mut dd) = (c, dd) else { panic!("abort then write must give a fresh writer") };
        c.write(real).unwrap();
        c.commit(&store, 0, &t).unwrap();
        let _e = ing.writer("default", "R", 0, "").map(|mut e| e.write(b"1"));
        if let Some(dd) = dd.as_mut() {
            let _ = dd.truncate();
            let _ = dd.write(b"EVIL EVIL EVIL EVIL!");
        }
        let blob = store.blob_path(&t).unwrap();
        assert_eq!(fs::read(&blob).unwrap(), real, "a committed blob was rewritten");
        assert!(fs::metadata(&blob).unwrap().permissions().readonly(), "a committed blob stays writable");
        fs::remove_dir_all(&d).unwrap();
    }

    /// The ingest data file and its sidecar hold layer bytes before they are
    /// committed, so they are private to the daemon's user whatever the umask,
    /// like the store's own staging file (`Store::open_ingest_file`). A file
    /// an earlier Kiri left at the default 0644 is made private when resumed.
    #[test]
    fn the_ingest_files_are_private_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD: &str = "KIRI_TEST_INGEST_UMASK_DIR";
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        if let Some(base) = std::env::var_os(CHILD) {
            let base = Path::new(&base);
            // SAFETY: umask only changes this process's file-creation mask,
            // and this process runs this test alone.
            for mask in [0o000, 0o022] {
                unsafe { libc::umask(mask) };
                let sub = base.join(format!("m{mask:03o}"));
                let ing = Ingests::open(&sub).unwrap();
                let mut w = ing.writer("default", "private", 0, "").unwrap();
                w.write(b"kept").unwrap();
                drop(w);
                let dir = sub.join("tmp/ingest");
                let k = key("default", "private");
                // Verify initial creation permissions BEFORE testing resume tightening.
                assert_eq!(mode(&dir), 0o700, "umask {mask:03o}: ingest dir must be 0700");
                assert_eq!(mode(&dir.join(&k)), 0o600, "umask {mask:03o}: initial data file must be 0600");
                assert_eq!(mode(&dir.join(format!("{k}.json"))), 0o600, "umask {mask:03o}: initial sidecar must be 0600");
                // Stand in for files an older Kiri created under a wider mode.
                for p in [dir.join(&k), dir.join(format!("{k}.json"))] {
                    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
                }
                let ing = Ingests::open(&sub).unwrap();
                let w = ing.writer("default", "private", 0, "").unwrap();
                assert_eq!(w.contents(), b"kept", "resume must keep what was written");
                assert_eq!(mode(&dir.join(&k)), 0o600, "resumed data file must be tightened to 0600");
                assert_eq!(mode(&dir.join(format!("{k}.json"))), 0o600, "resumed sidecar must be tightened to 0600");
            }
            return;
        }
        let d = scratch("umask");
        let name = "daemon::ingest::tests::the_ingest_files_are_private_whatever_the_umask";
        let child = std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact", name, "--test-threads=1"]).env(CHILD, &d).output().unwrap();
        assert!(child.status.success(), "{}\n{}", String::from_utf8_lossy(&child.stdout), String::from_utf8_lossy(&child.stderr));
        let _ = fs::remove_dir_all(&d);
    }

    /// Links, FIFOs, hardlinks, and missing non-empty partial files are
    /// rejected safely without following links, blocking, or corrupting digests.
    #[test]
    fn a_link_at_the_sidecar_temp_is_not_written_through() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = scratch("sidecar-link");
        let ing = Ingests::open(&d).unwrap();
        let dir = d.join("tmp/ingest");
        let k = key("default", "linked");
        let sentinel = d.join("sentinel");
        fs::write(&sentinel, b"untouched").unwrap();
        std::os::unix::fs::symlink(&sentinel, dir.join(format!("{k}.json.tmp"))).unwrap();
        let mut w = ing.writer("default", "linked", 0, "").unwrap();
        w.write(b"abc").unwrap();
        assert_eq!(fs::read(&sentinel).unwrap(), b"untouched", "a link at the sidecar's temp path was written through");
        let side = dir.join(format!("{k}.json"));
        assert!(!fs::symlink_metadata(&side).unwrap().file_type().is_symlink(), "the sidecar must be a regular file");
        assert!(Ingests::open(&d).unwrap().status("default", "linked").is_some(), "the sidecar holds the ingest");
        // Resuming when a symlink sits at the sidecar path must not chmod the target.
        drop(w);
        fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o644)).unwrap();
        fs::remove_file(&side).unwrap();
        std::os::unix::fs::symlink(&sentinel, &side).unwrap();
        let w2 = ing.writer("default", "linked", 0, "").unwrap();
        assert_eq!(fs::metadata(&sentinel).unwrap().permissions().mode() & 0o777, 0o644, "resume must not chmod through a sidecar symlink");
        drop(w2);

        // A FIFO at the sidecar or data path must not block open() and must be rejected for data.
        let data_path = dir.join(&k);
        let mkfifo = |p: &Path| {
            let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0, "mkfifo failed");
        };
        fs::remove_file(&side).unwrap();
        mkfifo(&side);
        let w3 = ing.writer("default", "linked", 0, "").unwrap();
        drop(w3);

        // A hardlink at the data path must be refused on resume.
        let hard = d.join("extra-link");
        fs::hard_link(&data_path, &hard).unwrap();
        assert!(ing.writer("default", "linked", 0, "").is_err(), "resume must refuse hardlinked data file");
        fs::remove_file(&hard).unwrap();

        // A same-length replacement of the partial file must be rejected by re-hashing on resume.
        fs::write(&data_path, b"xyz").unwrap();
        assert!(ing.writer("default", "linked", 0, "").is_err(), "resume must reject same-length tampered partial file");

        // Deleting a non-empty partial file must fail resume instead of committing stale digest state.
        fs::remove_file(&data_path).unwrap();
        assert!(ing.writer("default", "linked", 0, "").is_err(), "resume must reject missing non-empty partial file");

        // A FIFO at the data path must fail immediately without blocking.
        mkfifo(&data_path);
        assert!(ing.writer("default", "linked", 0, "").is_err(), "resume must reject FIFO data path without blocking");
        fs::remove_dir_all(&d).unwrap();
    }
}
