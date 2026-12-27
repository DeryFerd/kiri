//! Virtio-FS device (device ID 26) implementing FUSE v7.31 over host
//! `ShareDir` directories.
//!
//! Inode `1` is a synthetic read-only root containing each named `ShareDir`
//! (e.g., `Users -> /Users`, `Volumes -> /Volumes`, `private -> /private`),
//! matching `VZMultipleDirectoryShare` so `kiri-init` mounts `kiri-mac` at
//! `/mnt/mac` identically across backends.

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::Share;

use super::mem::GuestMemory;
use super::virtio::{ConcurrentVirtioDevice, Desc, VIRTIO_F_VERSION_1, VirtQueue, VirtioDevice};

const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 31;

// FUSE opcodes (include/uapi/linux/fuse.h)
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
const FUSE_READLINK: u32 = 5;
const FUSE_SYMLINK: u32 = 6;
const FUSE_MKNOD: u32 = 8;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
const FUSE_RENAME: u32 = 12;
const FUSE_LINK: u32 = 13;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_WRITE: u32 = 16;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_FSYNC: u32 = 20;
const FUSE_SETXATTR: u32 = 21;
const FUSE_GETXATTR: u32 = 22;
const FUSE_LISTXATTR: u32 = 23;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_FSYNCDIR: u32 = 30;
const FUSE_ACCESS: u32 = 34;
const FUSE_CREATE: u32 = 35;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_FALLOCATE: u32 = 43;
const FUSE_READDIRPLUS: u32 = 44;
const FUSE_RENAME2: u32 = 45;
const FUSE_LSEEK: u32 = 46;

// FUSE_INIT flags
const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_DONT_MASK: u32 = 1 << 6;
const FUSE_DO_READDIRPLUS: u32 = 1 << 13;
const FUSE_READDIRPLUS_AUTO: u32 = 1 << 14;
const FUSE_MAX_PAGES: u32 = 1 << 22;

// FUSE setattr valid bits
const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_FH: u32 = 1 << 6;
const FATTR_ATIME_NOW: u32 = 1 << 7;
const FATTR_MTIME_NOW: u32 = 1 << 8;

const FUSE_GETATTR_FH: u32 = 1 << 0;
const FUSE_WRITE_CACHE: u32 = 1 << 0;

// Linux fallocate mode bits (include/uapi/linux/falloc.h)
const LINUX_FALLOC_FL_KEEP_SIZE: u32 = 0x01;
const LINUX_FALLOC_FL_PUNCH_HOLE: u32 = 0x02;

// Linux lseek whence values (differ from macOS where SEEK_HOLE=3, SEEK_DATA=4)
const LINUX_SEEK_SET: u32 = 0;
const LINUX_SEEK_CUR: u32 = 1;
const LINUX_SEEK_END: u32 = 2;
const LINUX_SEEK_DATA: u32 = 3;
const LINUX_SEEK_HOLE: u32 = 4;

// macOS Darwin fcntl / xattr flags not always exported by libc
const MAC_O_SYMLINK: libc::c_int = 0x0020_0000;
const MAC_O_NOFOLLOW_ANY: libc::c_int = 0x2000_0000;
const MAC_O_SEARCH: libc::c_int = 0x4000_0000 | libc::O_DIRECTORY;
const MAC_XATTR_NOFOLLOW_ANY: libc::c_int = 0x0040;

// macOS msdosfs assigns FILENO_EMPTY (999999999) to every 0-byte file on older macOS
const MSDOSFS_FILENO_EMPTY: u64 = 999_999_999;

// Cap guest open-file and open-dir handles so containers cannot exhaust the
// daemon's RLIMIT_NOFILE or memory budget.
const DEFAULT_MAX_OPEN_FILES: usize = 4096;
const DEFAULT_MAX_OPEN_DIRS: usize = 4096;

type MkfifoatFn = unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::mode_t) -> libc::c_int;

/// `mkfifoat` arrived in macOS 13.0; load it dynamically so the binary stays
/// compatible with macOS 12.3 while HVF (macOS 15+) always gets confined creation.
fn mkfifoat_fn() -> Option<MkfifoatFn> {
    static FN: std::sync::OnceLock<Option<MkfifoatFn>> = std::sync::OnceLock::new();
    *FN.get_or_init(|| {
        // SAFETY: `dlsym` with NUL-terminated symbol name.
        let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"mkfifoat".as_ptr()) };
        (!p.is_null()).then(|| unsafe { std::mem::transmute::<*mut libc::c_void, MkfifoatFn>(p) })
    })
}

#[repr(C)]
struct Fpunchhole {
    fp_flags: libc::c_uint,
    reserved: libc::c_uint,
    fp_offset: libc::off_t,
    fp_length: libc::off_t,
}

// Linux errno values that differ from macOS Darwin
const LINUX_EPERM: i32 = 1;
const LINUX_ENOENT: i32 = 2;
const LINUX_EIO: i32 = 5;
const LINUX_ENXIO: i32 = 6;
const LINUX_EBADF: i32 = 9;
const LINUX_EAGAIN: i32 = 11;
const LINUX_EACCES: i32 = 13;
#[cfg(test)]
const LINUX_EEXIST: i32 = 17;
const LINUX_EISDIR: i32 = 21;
const LINUX_EINVAL: i32 = 22;
const LINUX_EMFILE: i32 = 24;
const LINUX_EFBIG: i32 = 27;
const LINUX_EROFS: i32 = 30;
#[cfg(test)]
const LINUX_ERANGE: i32 = 34;
const LINUX_EDEADLK: i32 = 35;
const LINUX_ENAMETOOLONG: i32 = 36;
const LINUX_ENOLCK: i32 = 37;
const LINUX_ENOSYS: i32 = 38;
const LINUX_ENOTEMPTY: i32 = 39;
const LINUX_ELOOP: i32 = 40;
const LINUX_ENODATA: i32 = 61;
const LINUX_EOVERFLOW: i32 = 75;
const LINUX_EILSEQ: i32 = 84;
const LINUX_EOPNOTSUPP: i32 = 95;
const LINUX_ESTALE: i32 = 116;
const LINUX_EDQUOT: i32 = 122;

// Linux RENAME_* flags (include/uapi/linux/fs.h) and macOS renameatx_np flags
const LINUX_RENAME_NOREPLACE: u32 = 1 << 0;
const LINUX_RENAME_EXCHANGE: u32 = 1 << 1;
const MAC_RENAME_SWAP: libc::c_uint = 0x0000_0002;
const MAC_RENAME_EXCL: libc::c_uint = 0x0000_0004;

// Linux XATTR_* flags (differ from macOS XATTR_CREATE=0x2 / XATTR_REPLACE=0x4)
const LINUX_XATTR_CREATE: u32 = 0x1;
const LINUX_XATTR_REPLACE: u32 = 0x2;
const XATTR_MAX_SIZE: usize = 65536;

unsafe extern "C" {
    fn renameatx_np(
        fromfd: libc::c_int,
        from: *const libc::c_char,
        tofd: libc::c_int,
        to: *const libc::c_char,
        flags: libc::c_uint,
    ) -> libc::c_int;
}

// Linux ARM64 O_* flags (differ from macOS Darwin)
const LINUX_O_ACCMODE: u32 = 0o3;
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_EXCL: u32 = 0o200;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;
const LINUX_O_NONBLOCK: u32 = 0o4000;
const LINUX_O_DIRECTORY: u32 = 0o40000;
const LINUX_O_NOFOLLOW: u32 = 0o100000;

const ROOT_INODE: u64 = 1;
const ENTRY_TTL_SECS: u64 = 1;
const ATTR_TTL_SECS: u64 = 1;

pub fn macos_to_linux_errno(e: i32) -> i32 {
    match e {
        // Darwin EDEADLK (11) vs Linux EDEADLK (35); check before 1..=34 passthrough.
        libc::EDEADLK => LINUX_EDEADLK,
        libc::EAGAIN => LINUX_EAGAIN,
        libc::ENAMETOOLONG => LINUX_ENAMETOOLONG,
        libc::ENOLCK => LINUX_ENOLCK,
        libc::ENOTEMPTY => LINUX_ENOTEMPTY,
        libc::ENOSYS => LINUX_ENOSYS,
        libc::ENOTSUP | libc::EOPNOTSUPP => LINUX_EOPNOTSUPP,
        libc::ELOOP => LINUX_ELOOP,
        libc::EOVERFLOW => LINUX_EOVERFLOW,
        libc::EILSEQ => LINUX_EILSEQ,
        libc::ESTALE => LINUX_ESTALE,
        libc::EDQUOT => LINUX_EDQUOT,
        libc::ENOATTR => LINUX_ENODATA,
        other if other > 0 && other <= 34 => other,
        _ => LINUX_EIO,
    }
}

pub fn linux_to_macos_open_flags(lf: u32) -> libc::c_int {
    let mut mf = match lf & LINUX_O_ACCMODE {
        1 => libc::O_WRONLY,
        2 => libc::O_RDWR,
        _ => libc::O_RDONLY,
    };
    if lf & LINUX_O_CREAT != 0 {
        mf |= libc::O_CREAT;
    }
    if lf & LINUX_O_EXCL != 0 {
        mf |= libc::O_EXCL;
    }
    if lf & LINUX_O_TRUNC != 0 {
        mf |= libc::O_TRUNC;
    }
    if lf & LINUX_O_APPEND != 0 {
        mf |= libc::O_APPEND;
    }
    if lf & LINUX_O_NONBLOCK != 0 {
        mf |= libc::O_NONBLOCK;
    }
    if lf & LINUX_O_DIRECTORY != 0 {
        mf |= libc::O_DIRECTORY;
    }
    if lf & LINUX_O_NOFOLLOW != 0 {
        mf |= libc::O_NOFOLLOW;
    }
    mf
}

fn cstr_path(p: &Path) -> Result<CString, i32> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| LINUX_EINVAL)
}

fn lstat_path(p: &Path) -> Result<libc::stat, i32> {
    let cs = cstr_path(p)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(cs.as_ptr(), &mut st) } != 0 {
        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    Ok(st)
}

fn fstat_fd(fd: libc::c_int) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
    }
    Ok(st)
}

fn pread_retry(fd: libc::c_int, buf: &mut [u8], offset: u64) -> Result<usize, i32> {
    loop {
        let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), offset as libc::off_t) };
        if n < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(macos_to_linux_errno(err));
        }
        return Ok(n as usize);
    }
}

fn pwrite_retry(fd: libc::c_int, data: &[u8], offset: u64) -> Result<usize, i32> {
    loop {
        let n = unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), offset as libc::off_t) };
        if n < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(macos_to_linux_errno(err));
        }
        return Ok(n as usize);
    }
}

fn write_retry(fd: libc::c_int, data: &[u8]) -> Result<usize, i32> {
    loop {
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            if err == libc::EINTR {
                continue;
            }
            return Err(macos_to_linux_errno(err));
        }
        return Ok(n as usize);
    }
}

fn fsync_retry(fd: libc::c_int) -> Result<(), i32> {
    loop {
        if unsafe { libc::fsync(fd) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
        if err == libc::EINTR {
            continue;
        }
        return Err(macos_to_linux_errno(err));
    }
}

/// The uid and gid a request came from, in its FUSE header.
#[derive(Clone, Copy, Debug, Default)]
struct Caller {
    uid: u32,
    gid: u32,
}

/// The file's attributes, owned by the caller: Apple's virtiofs server says so
/// in every reply, and the guest kernel (its `caller_owner` patches) counts on
/// it. The Mac's own owner (501:20) would show in containers, on a file they
/// just made or whose kept owner was taken away (#1442).
fn encode_fuse_attr(out: &mut Vec<u8>, ino: u64, st: &libc::stat, caller: Caller) {
    out.extend_from_slice(&ino.to_le_bytes());
    out.extend_from_slice(&(st.st_size as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_blocks as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_atime as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_mtime as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_ctime as u64).to_le_bytes());
    out.extend_from_slice(&(st.st_atime_nsec as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_mtime_nsec as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_ctime_nsec as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_mode as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_nlink as u32).to_le_bytes());
    out.extend_from_slice(&caller.uid.to_le_bytes());
    out.extend_from_slice(&caller.gid.to_le_bytes());
    out.extend_from_slice(&(st.st_rdev as u32).to_le_bytes());
    out.extend_from_slice(&(st.st_blksize as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

fn encode_root_attr(out: &mut Vec<u8>, n_entries: usize) {
    out.extend_from_slice(&ROOT_INODE.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // size
    out.extend_from_slice(&0u64.to_le_bytes()); // blocks
    out.extend_from_slice(&0u64.to_le_bytes()); // atime
    out.extend_from_slice(&0u64.to_le_bytes()); // mtime
    out.extend_from_slice(&0u64.to_le_bytes()); // ctime
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(u32::from(libc::S_IFDIR) | 0o555).to_le_bytes());
    out.extend_from_slice(&((2 + n_entries) as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // uid
    out.extend_from_slice(&0u32.to_le_bytes()); // gid
    out.extend_from_slice(&0u32.to_le_bytes()); // rdev
    out.extend_from_slice(&4096u32.to_le_bytes()); // blksize
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
}

fn encode_entry_out(out: &mut Vec<u8>, nodeid: u64, attr_ino: u64, st: &libc::stat, caller: Caller) {
    out.extend_from_slice(&nodeid.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes()); // generation
    out.extend_from_slice(&ENTRY_TTL_SECS.to_le_bytes());
    out.extend_from_slice(&ATTR_TTL_SECS.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    encode_fuse_attr(out, attr_ino, st, caller);
}

fn dtype_from_mode(mode: u32) -> u32 {
    match mode & u32::from(libc::S_IFMT) {
        x if x == u32::from(libc::S_IFREG) => libc::DT_REG as u32,
        x if x == u32::from(libc::S_IFDIR) => libc::DT_DIR as u32,
        x if x == u32::from(libc::S_IFLNK) => libc::DT_LNK as u32,
        x if x == u32::from(libc::S_IFCHR) => libc::DT_CHR as u32,
        x if x == u32::from(libc::S_IFBLK) => libc::DT_BLK as u32,
        x if x == u32::from(libc::S_IFIFO) => libc::DT_FIFO as u32,
        x if x == u32::from(libc::S_IFSOCK) => libc::DT_SOCK as u32,
        _ => libc::DT_UNKNOWN as u32,
    }
}

fn validate_name(raw: &[u8]) -> Result<&OsStr, i32> {
    let name = raw.split(|&b| b == 0).next().unwrap_or(raw);
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        return Err(LINUX_EINVAL);
    }
    Ok(OsStr::from_bytes(name))
}

struct DirEntrySnap {
    name: Vec<u8>,
    ino: u64,
    dtype: u32,
    rel: Option<(usize, PathBuf)>,
    stat: Option<libc::stat>,
}

struct OpenDir {
    nodeid: u64,
    snap: Arc<Vec<DirEntrySnap>>,
}

struct OpenFile {
    fd: Arc<OwnedFd>,
    nodeid: u64,
    writable: bool,
    append: bool,
}

type HostKey = (libc::dev_t, libc::ino_t);

struct OpenedRoot {
    fd: Arc<OwnedFd>,
    canonical_dir: Option<PathBuf>,
}

/// Resolves the kernel's exact canonical path of an already-opened directory fd
/// via Darwin `F_GETPATH` so `dir_fd` and `canonical_dir` can never diverge.
fn fd_canonical_path(fd: libc::c_int) -> Option<PathBuf> {
    let mut buf = [0u8; libc::PATH_MAX as usize];
    if unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) } != 0 {
        return None;
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if nul == 0 {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(&buf[..nul])))
}

struct ShareRoot {
    name: String,
    dir: PathBuf,
    ino: u64,
    opened: Mutex<Option<OpenedRoot>>,
    /// Per-root rename generation: bumped to odd before a rename on this root
    /// and to even after the cache update completes. Only renames advance this
    /// counter so unrelated creates/unlinks never look like directory moves.
    ns_gen: AtomicU64,
    /// Per-root namespace mutation counter: bumped on creates, unlinks, rmdirs,
    /// links, symlinks, and renames so `READDIRPLUS` and `LOOKUP` detect
    /// unlink+recreate races without interfering with rename parity.
    mut_gen: AtomicU64,
    /// Leaf condvar signaled when `ns_gen` transitions back to even so concurrent
    /// lookups/stats that hit an in-flight rename wake immediately without spinning.
    ns_wait: (Mutex<()>, Condvar),
    /// Per-root lock serializing overlapping renames within this share root
    /// without ever blocking unrelated share roots.
    rename_mu: Mutex<()>,
}

impl ShareRoot {
    fn wait_ns_even(&self, max_wait: Duration) {
        if (self.ns_gen.load(Ordering::Acquire) & 1) == 0 {
            return;
        }
        let deadline = Instant::now() + max_wait;
        let mut g = self.ns_wait.0.lock().unwrap_or_else(|e| e.into_inner());
        while (self.ns_gen.load(Ordering::Acquire) & 1) != 0 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            if rem.is_zero() {
                break;
            }
            let (next, res) = self.ns_wait.1.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
            g = next;
            if res.timed_out() {
                break;
            }
        }
    }
}

/// RAII guard that keeps a share root's `ns_gen` odd while a rename is in
/// flight and advances it to the next even generation on scope exit.
struct NsGenGuard<'a> {
    roots: &'a [ShareRoot],
    r1: usize,
    r2: Option<usize>,
}

impl<'a> NsGenGuard<'a> {
    fn enter(roots: &'a [ShareRoot], a: usize, b: usize) -> Self {
        let (r1, r2) = if a == b { (a, None) } else if a < b { (a, Some(b)) } else { (b, Some(a)) };
        roots[r1].ns_gen.fetch_add(1, Ordering::AcqRel);
        if let Some(second) = r2 {
            roots[second].ns_gen.fetch_add(1, Ordering::AcqRel);
        }
        Self { roots, r1, r2 }
    }
}

impl Drop for NsGenGuard<'_> {
    fn drop(&mut self) {
        if let Some(second) = self.r2 {
            self.roots[second].ns_gen.fetch_add(1, Ordering::AcqRel);
            let _g = self.roots[second].ns_wait.0.lock().unwrap_or_else(|e| e.into_inner());
            self.roots[second].ns_wait.1.notify_all();
        }
        self.roots[self.r1].ns_gen.fetch_add(1, Ordering::AcqRel);
        let _g = self.roots[self.r1].ns_wait.0.lock().unwrap_or_else(|e| e.into_inner());
        self.roots[self.r1].ns_wait.1.notify_all();
    }
}

/// RAII reservation for one slot in `FsState::open_files` so concurrent opens
/// fail fast with `EMFILE` BEFORE creating or truncating any host file.
struct OpenFileReservation<'a> {
    fs: &'a VirtioFs,
    active: bool,
}

impl<'a> OpenFileReservation<'a> {
    fn try_reserve(fs: &'a VirtioFs, req_epoch: u64) -> Result<Self, i32> {
        let mut st = fs.state();
        if st.epoch != req_epoch {
            return Err(LINUX_ESTALE);
        }
        if st.open_files.len().saturating_add(st.reserved_open_files) >= fs.max_open_files {
            return Err(LINUX_EMFILE);
        }
        st.reserved_open_files += 1;
        Ok(Self { fs, active: true })
    }

    fn consume(&mut self, st: &mut FsState) {
        if self.active {
            st.reserved_open_files = st.reserved_open_files.saturating_sub(1);
            self.active = false;
        }
    }
}

impl Drop for OpenFileReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut st = self.fs.state();
            st.reserved_open_files = st.reserved_open_files.saturating_sub(1);
            self.active = false;
        }
    }
}

struct InodeEntry {
    /// `(root_idx, rel_path)` aliases under `roots[root_idx].dir` (`""` for the
    /// root itself). Each alias tracks its own share root so cross-root hard
    /// links and renames stay isolated.
    paths: Vec<(usize, PathBuf)>,
    host_key: Option<HostKey>,
    open_fhs: Vec<u64>,
    nlookup: u64,
    dead: bool,
}

impl InodeEntry {
    fn primary_alias(&self) -> Option<&(usize, PathBuf)> {
        self.paths.first()
    }
}

enum XattrTarget {
    Fd(Arc<OwnedFd>),
    ConfinedPath(PathBuf, libc::c_int),
}

/// True when `st` is a 0-byte regular file on macOS `msdosfs`, where all empty
/// files share the synthetic `FILENO_EMPTY` (999999999) inode number.
fn is_msdos_empty_file(st: &libc::stat) -> bool {
    st.st_ino == MSDOSFS_FILENO_EMPTY
        && st.st_size == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
}

fn rel_cstr(rel: &Path) -> Result<CString, i32> {
    if rel.as_os_str().is_empty() {
        Ok(CString::new(".").unwrap())
    } else {
        cstr_path(rel)
    }
}

fn split_parent_leaf(rel: &Path) -> Option<(&Path, &OsStr)> {
    let leaf = rel.file_name()?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    Some((parent, leaf))
}

struct FsState {
    epoch: u64,
    inodes: HashMap<u64, InodeEntry>,
    host_to_ino: HashMap<HostKey, u64>,
    path_to_ino: HashMap<(usize, PathBuf), u64>,
    dir_children: HashMap<(usize, PathBuf), HashSet<PathBuf>>,
    next_ino: u64,
    open_files: HashMap<u64, OpenFile>,
    reserved_open_files: usize,
    open_dirs: HashMap<u64, OpenDir>,
    next_fh: u64,
}

impl FsState {
    fn refresh_host_key(&mut self, nodeid: u64, st: &libc::stat) {
        let new_key = (!is_msdos_empty_file(st)).then_some((st.st_dev, st.st_ino));
        let old_key = match self.inodes.get(&nodeid) {
            Some(e) if !e.dead && e.host_key != new_key => e.host_key,
            _ => return,
        };
        if let Some(old_k) = old_key
            && self.host_to_ino.get(&old_k) == Some(&nodeid)
        {
            self.host_to_ino.remove(&old_k);
        }
        if let Some(nk) = new_key {
            self.host_to_ino.insert(nk, nodeid);
        }
        if let Some(e) = self.inodes.get_mut(&nodeid) {
            e.host_key = new_key;
        }
    }

    fn prune_empty_dir_children(&mut self, root_idx: usize, mut child: PathBuf) {
        while !child.as_os_str().is_empty() {
            if self.path_to_ino.contains_key(&(root_idx, child.clone()))
                || self.dir_children.contains_key(&(root_idx, child.clone()))
            {
                break;
            }
            let parent = child.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
            let key = (root_idx, parent.clone());
            let emptied = if let Some(set) = self.dir_children.get_mut(&key) {
                set.remove(&child);
                set.is_empty()
            } else {
                false
            };
            if emptied {
                self.dir_children.remove(&key);
            }
            child = parent;
        }
    }

    fn index_add_path(&mut self, ino: u64, root_idx: usize, rel: PathBuf) {
        if let Some(&prev_ino) = self.path_to_ino.get(&(root_idx, rel.clone()))
            && prev_ino != ino
        {
            let _ = self.index_remove_path(root_idx, &rel);
        }
        let alias = (root_idx, rel.clone());
        if let Some(e) = self.inodes.get_mut(&ino) {
            if let Some(pos) = e.paths.iter().position(|a| a == &alias) {
                if pos != 0 {
                    e.paths.remove(pos);
                    e.paths.insert(0, alias);
                }
            } else {
                e.paths.insert(0, alias);
            }
        }
        self.path_to_ino.insert((root_idx, rel.clone()), ino);
        let mut cur = rel;
        while !cur.as_os_str().is_empty() {
            let parent = cur.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
            let inserted = self.dir_children.entry((root_idx, parent.clone())).or_default().insert(cur);
            if !inserted {
                break;
            }
            cur = parent;
        }
    }

    fn index_remove_path(&mut self, root_idx: usize, rel: &Path) -> Option<u64> {
        let ino = self.path_to_ino.remove(&(root_idx, rel.to_path_buf()))?;
        self.prune_empty_dir_children(root_idx, rel.to_path_buf());
        if let Some(e) = self.inodes.get_mut(&ino) {
            e.paths.retain(|(r, p)| !(*r == root_idx && p == rel));
        }
        Some(ino)
    }

    fn collect_cached_subtree(&self, root_idx: usize, root_rel: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root_rel.to_path_buf()];
        while let Some(cur) = stack.pop() {
            if self.path_to_ino.contains_key(&(root_idx, cur.clone())) {
                out.push(cur.clone());
            }
            if let Some(children) = self.dir_children.get(&(root_idx, cur)) {
                for ch in children {
                    stack.push(ch.clone());
                }
            }
        }
        out
    }

    fn mark_node_dead(&mut self, ino: u64) {
        if let Some(e) = self.inodes.get_mut(&ino) {
            e.dead = true;
            if let Some(k) = e.host_key
                && self.host_to_ino.get(&k) == Some(&ino)
            {
                self.host_to_ino.remove(&k);
            }
        }
    }

    fn mark_subtree_dead_matching(
        &mut self,
        root_idx: usize,
        root_rel: &Path,
        skip: Option<(usize, &Path)>,
        expected_root_key: Option<HostKey>,
    ) {
        if let Some(expected) = expected_root_key
            && let Some(&ino) = self.path_to_ino.get(&(root_idx, root_rel.to_path_buf()))
            && let Some(e) = self.inodes.get(&ino)
            && e.host_key.is_some_and(|k| k != expected)
        {
            // Another worker already placed a different inode at `root_rel`;
            // do not kill the newer mapping.
            return;
        }
        let paths = self.collect_cached_subtree(root_idx, root_rel);
        for p in paths {
            if skip.is_some_and(|(sr, sp)| sr == root_idx && (p == sp || p.starts_with(sp))) {
                continue;
            }
            if let Some(ino) = self.index_remove_path(root_idx, &p)
                && self.inodes.get(&ino).is_none_or(|e| e.paths.is_empty())
            {
                self.mark_node_dead(ino);
            }
        }
    }

    fn mark_subtree_dead(&mut self, root_idx: usize, root_rel: &Path, skip: Option<(usize, &Path)>) {
        self.mark_subtree_dead_matching(root_idx, root_rel, skip, None);
    }

    fn move_subtree(&mut self, from_root: usize, from_rel: &Path, to_root: usize, to_rel: &Path) {
        let paths = self.collect_cached_subtree(from_root, from_rel);
        let mut moved = Vec::with_capacity(paths.len());
        for old_p in paths {
            if let Some(ino) = self.index_remove_path(from_root, &old_p) {
                let new_p = if old_p == from_rel {
                    to_rel.to_path_buf()
                } else if let Ok(tail) = old_p.strip_prefix(from_rel) {
                    to_rel.join(tail)
                } else {
                    continue;
                };
                moved.push((ino, new_p));
            }
        }
        for (ino, new_p) in moved {
            self.index_add_path(ino, to_root, new_p);
        }
    }

    fn alloc_or_get_ino_opts(&mut self, root_idx: usize, st: &libc::stat, rel: PathBuf, allow_dir_move: bool) -> u64 {
        if is_msdos_empty_file(st) {
            if let Some(&ino) = self.path_to_ino.get(&(root_idx, rel.clone()))
                && let Some(e) = self.inodes.get_mut(&ino)
                && !e.dead
            {
                e.nlookup = e.nlookup.saturating_add(1);
                if allow_dir_move {
                    self.refresh_host_key(ino, st);
                }
                return ino;
            }
            let ino = self.next_ino;
            self.next_ino += 1;
            self.inodes.insert(
                ino,
                InodeEntry {
                    paths: Vec::new(),
                    host_key: None,
                    open_fhs: Vec::new(),
                    nlookup: 1,
                    dead: false,
                },
            );
            self.index_add_path(ino, root_idx, rel);
            return ino;
        }

        let key = (st.st_dev, st.st_ino);
        if let Some(&ino) = self.host_to_ino.get(&key)
            && let Some(e) = self.inodes.get_mut(&ino)
            && !e.dead
        {
            e.nlookup = e.nlookup.saturating_add(1);
            let old_dir = if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                e.primary_alias()
                    .filter(|(r, p)| *r != root_idx || *p != rel)
                    .cloned()
            } else {
                None
            };
            if let Some((old_root, old_rel)) = old_dir {
                if allow_dir_move {
                    if let Some(&prev_ino) = self.path_to_ino.get(&(root_idx, rel.clone()))
                        && prev_ino != ino
                    {
                        self.mark_subtree_dead(root_idx, &rel, Some((old_root, &old_rel)));
                    }
                    self.move_subtree(old_root, &old_rel, root_idx, &rel);
                }
            } else {
                self.index_add_path(ino, root_idx, rel);
            }
            return ino;
        }

        let _ = self.index_remove_path(root_idx, &rel);

        let ino = self.next_ino;
        self.next_ino += 1;
        self.host_to_ino.insert(key, ino);
        self.inodes.insert(
            ino,
            InodeEntry {
                paths: Vec::new(),
                host_key: Some(key),
                open_fhs: Vec::new(),
                nlookup: 1,
                dead: false,
            },
        );
        self.index_add_path(ino, root_idx, rel);
        ino
    }

    fn forget_one(&mut self, ino: u64, nlookup: u64, roots: &[ShareRoot]) {
        if ino == ROOT_INODE || roots.iter().any(|r| r.ino == ino) {
            return;
        }
        let remove = if let Some(e) = self.inodes.get_mut(&ino) {
            e.nlookup = e.nlookup.saturating_sub(nlookup);
            e.nlookup == 0 && e.open_fhs.is_empty()
        } else {
            false
        };
        if remove && let Some(e) = self.inodes.remove(&ino) {
            for (ridx, p) in e.paths {
                if self.path_to_ino.get(&(ridx, p.clone())) == Some(&ino) {
                    self.path_to_ino.remove(&(ridx, p.clone()));
                    self.prune_empty_dir_children(ridx, p);
                }
            }
            if let Some(k) = e.host_key
                && self.host_to_ino.get(&k) == Some(&ino)
            {
                self.host_to_ino.remove(&k);
            }
        }
    }

    fn live_entry(&self, nodeid: u64) -> Result<&InodeEntry, i32> {
        let e = self.inodes.get(&nodeid).ok_or(LINUX_ENOENT)?;
        if e.dead {
            return Err(LINUX_ENOENT);
        }
        Ok(e)
    }

    fn any_open_fd_for_node(&self, nodeid: u64, require_writable: bool) -> Option<Arc<OwnedFd>> {
        let e = self.inodes.get(&nodeid)?;
        for &fh in &e.open_fhs {
            if let Some(of) = self.open_files.get(&fh)
                && (!require_writable || of.writable)
            {
                return Some(Arc::clone(&of.fd));
            }
        }
        None
    }

    fn resolve_child(&self, parent: u64, name: &OsStr, roots: &[ShareRoot]) -> Result<(usize, PathBuf), i32> {
        if parent == ROOT_INODE {
            for (idx, r) in roots.iter().enumerate() {
                if r.name.as_bytes() == name.as_bytes() {
                    return Ok((idx, PathBuf::new()));
                }
            }
            return Err(LINUX_ENOENT);
        }
        let p = self.live_entry(parent)?;
        let (root_idx, base) = p.primary_alias().ok_or(LINUX_ENOENT)?;
        let rel = if base.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            base.join(name)
        };
        Ok((*root_idx, rel))
    }

    /// Derives `parent_nodeid/leaf` from the parent's CURRENT cached alias while
    /// holding `FsState`, preventing a create/lookup/unlink/readdirplus racing a
    /// parent rename from indexing or removing under the pre-rename path.
    fn current_child_rel(
        &self,
        parent_nodeid: u64,
        fallback_root: usize,
        fallback_rel: PathBuf,
        leaf: &OsStr,
    ) -> (usize, PathBuf) {
        if parent_nodeid != ROOT_INODE
            && let Some(e) = self.inodes.get(&parent_nodeid)
            && !e.dead
            && let Some((ridx, base)) = e.primary_alias()
        {
            let rel = if base.as_os_str().is_empty() {
                PathBuf::from(leaf)
            } else {
                base.join(leaf)
            };
            return (*ridx, rel);
        }
        (fallback_root, fallback_rel)
    }

    /// Resets in-memory FUSE state to `new_epoch`, keeping `next_fh` and
    /// `next_ino` monotonic so pre-reset handles never collide with post-reset
    /// handles. Returns drained file descriptors to drop OUTSIDE all locks.
    fn reset_to_roots(&mut self, new_epoch: u64, roots: &[ShareRoot]) -> Vec<Arc<OwnedFd>> {
        self.epoch = new_epoch;
        let drained: Vec<Arc<OwnedFd>> = std::mem::take(&mut self.open_files).into_values().map(|of| of.fd).collect();
        self.open_dirs.clear();
        self.dir_children.clear();
        let root_inos: HashSet<u64> = roots.iter().map(|r| r.ino).collect();
        self.inodes.retain(|ino, _| root_inos.contains(ino));
        self.host_to_ino.retain(|_, ino| root_inos.contains(ino));
        self.path_to_ino.retain(|_, ino| root_inos.contains(ino));
        for e in self.inodes.values_mut() {
            e.open_fhs.clear();
            e.nlookup = 1;
            e.dead = false;
        }
        drained
    }
}

pub struct VirtioFs {
    tag: [u8; 36],
    roots: Vec<ShareRoot>,
    primary_dev: Option<libc::dev_t>,
    state: Mutex<FsState>,
    closing: AtomicBool,
    max_open_files: usize,
    max_open_dirs: usize,
}

impl VirtioFs {
    pub fn new(share: Share) -> Self {
        let mut tag = [0u8; 36];
        let tb = share.tag.as_bytes();
        let n = tb.len().min(36);
        tag[..n].copy_from_slice(&tb[..n]);

        let mut inodes = HashMap::new();
        let mut host_to_ino = HashMap::new();
        let mut path_to_ino = HashMap::new();
        let mut roots = Vec::with_capacity(share.dirs.len());
        let mut primary_dev = None;
        let mut next_ino = 2u64;
        for (root_idx, d) in share.dirs.into_iter().enumerate() {
            let ino = next_ino;
            next_ino += 1;
            let opened = cstr_path(&d.dir).ok().and_then(|cs| {
                let fd = unsafe {
                    libc::open(cs.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
                };
                if fd >= 0 {
                    let canonical_dir = fd_canonical_path(fd);
                    Some(OpenedRoot { fd: Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }), canonical_dir })
                } else {
                    None
                }
            });
            let st = opened
                .as_ref()
                .and_then(|o| fstat_fd(o.fd.as_raw_fd()).ok())
                .or_else(|| lstat_path(&d.dir).ok());
            if primary_dev.is_none() {
                primary_dev = st.map(|s| s.st_dev);
            }
            let host_key = st.map(|s| (s.st_dev, s.st_ino));
            if let Some(k) = host_key {
                host_to_ino.insert(k, ino);
            }
            let root_rel = PathBuf::new();
            path_to_ino.insert((root_idx, root_rel.clone()), ino);
            inodes.insert(
                ino,
                InodeEntry {
                    paths: vec![(root_idx, root_rel)],
                    host_key,
                    open_fhs: Vec::new(),
                    nlookup: 1,
                    dead: false,
                },
            );
            roots.push(ShareRoot {
                name: d.name,
                dir: d.dir,
                ino,
                opened: Mutex::new(opened),
                ns_gen: AtomicU64::new(0),
                mut_gen: AtomicU64::new(0),
                ns_wait: (Mutex::new(()), Condvar::new()),
                rename_mu: Mutex::new(()),
            });
        }

        Self {
            tag,
            roots,
            primary_dev,
            state: Mutex::new(FsState {
                epoch: 0,
                inodes,
                host_to_ino,
                path_to_ino,
                dir_children: HashMap::new(),
                next_ino,
                open_files: HashMap::new(),
                reserved_open_files: 0,
                open_dirs: HashMap::new(),
                next_fh: 1,
            }),
            closing: AtomicBool::new(false),
            max_open_files: DEFAULT_MAX_OPEN_FILES,
            max_open_dirs: DEFAULT_MAX_OPEN_DIRS,
        }
    }

    #[cfg(test)]
    fn with_max_open_files(mut self, max: usize) -> Self {
        self.max_open_files = max;
        self
    }

    #[cfg(test)]
    fn with_max_open_dirs(mut self, max: usize) -> Self {
        self.max_open_dirs = max;
        self
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FsState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stable guest `st_ino` / `d_ino` derived from host `(st_dev, st_ino)` so
    /// inode numbers stay constant across FUSE FORGET/re-LOOKUP and VM restarts.
    fn guest_ino(&self, st: &libc::stat) -> u64 {
        let raw = if self.primary_dev == Some(st.st_dev) {
            st.st_ino
        } else {
            ((st.st_dev as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) ^ st.st_ino
        };
        if raw <= ROOT_INODE {
            raw.wrapping_add(1 << 60)
        } else {
            raw
        }
    }

    fn opened_root(&self, root_idx: usize) -> Result<(Arc<OwnedFd>, Option<PathBuf>), i32> {
        if self.closing.load(Ordering::Acquire) {
            return Err(LINUX_EIO);
        }
        let r = self.roots.get(root_idx).ok_or(LINUX_ENOENT)?;
        if let Some(o) = r.opened.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return Ok((Arc::clone(&o.fd), o.canonical_dir.clone()));
        }
        let cs = cstr_path(&r.dir)?;
        let fd = unsafe {
            libc::open(cs.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT)));
        }
        let canonical_dir = fd_canonical_path(fd);
        let opened_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(fd) });
        let mut slot = r.opened.lock().unwrap_or_else(|e| e.into_inner());
        if self.closing.load(Ordering::Acquire) {
            // Do not repopulate `r.opened` once VM teardown has begun.
            return Err(LINUX_EIO);
        }
        if let Some(existing) = slot.as_ref() {
            Ok((Arc::clone(&existing.fd), existing.canonical_dir.clone()))
        } else {
            *slot = Some(OpenedRoot { fd: Arc::clone(&opened_fd), canonical_dir: canonical_dir.clone() });
            Ok((opened_fd, canonical_dir))
        }
    }

    fn root_fd(&self, root_idx: usize) -> Result<Arc<OwnedFd>, i32> {
        Ok(self.opened_root(root_idx)?.0)
    }

    /// Drains all open file handles and cached root directory fds for bounded
    /// asynchronous `close(2)` during VM teardown without holding any lock.
    pub(super) fn take_fds_for_close(&self) -> Vec<Arc<OwnedFd>> {
        self.closing.store(true, Ordering::Release);
        let mut out = {
            let mut st = self.state();
            st.epoch = st.epoch.wrapping_add(1);
            let drained: Vec<Arc<OwnedFd>> = std::mem::take(&mut st.open_files).into_values().map(|of| of.fd).collect();
            st.open_dirs.clear();
            drained
        };
        for r in &self.roots {
            if let Some(o) = r.opened.lock().unwrap_or_else(|e| e.into_inner()).take() {
                out.push(o.fd);
            }
        }
        out
    }

    /// Opens a non-root parent directory confined to its share root and verifies
    /// that its `(st_dev, st_ino)` matches `parent_nodeid`'s cached `host_key`
    /// so concurrent renames cannot redirect mutating ops to a replacement dir.
    /// Returns `(root_idx, parent_rel, fd, g0)` where `g0` is sampled under
    /// `FsState` alongside the aliases so callers can detect any rename after
    /// the alias snapshot.
    fn open_parent_verified(
        &self,
        parent_nodeid: u64,
        req_epoch: u64,
    ) -> Result<(usize, PathBuf, Arc<OwnedFd>, u64), i32> {
        self.open_parent_verified_inner(parent_nodeid, req_epoch, true)
    }

    /// Single-attempt variant for callers that already hold `NsGenGuard` on the
    /// target share root(s), so a failed parent open never waits on its own
    /// odd generation counter.
    fn open_parent_verified_nowait(
        &self,
        parent_nodeid: u64,
        req_epoch: u64,
    ) -> Result<(usize, PathBuf, Arc<OwnedFd>, u64), i32> {
        self.open_parent_verified_inner(parent_nodeid, req_epoch, false)
    }

    fn open_parent_verified_inner(
        &self,
        parent_nodeid: u64,
        req_epoch: u64,
        wait_on_rename: bool,
    ) -> Result<(usize, PathBuf, Arc<OwnedFd>, u64), i32> {
        let mut best_err: Option<i32> = None;
        let max_attempts = if wait_on_rename { 16 } else { 1 };
        for _attempt in 0..max_attempts {
            let (aliases, host_key) = {
                let st = self.state();
                if st.epoch != req_epoch {
                    return Err(LINUX_ESTALE);
                }
                let e = st.live_entry(parent_nodeid)?;
                let with_gen: Vec<(usize, PathBuf, u64)> = e
                    .paths
                    .iter()
                    .map(|(ridx, rel)| (*ridx, rel.clone(), self.roots[*ridx].ns_gen.load(Ordering::Acquire)))
                    .collect();
                (with_gen, e.host_key)
            };
            if aliases.is_empty() {
                return Err(LINUX_ENOENT);
            }
            let mut changed_root: Option<usize> = None;
            for (root_idx, rel, g0) in aliases {
                match self.open_dir_confined(root_idx, &rel) {
                    Ok(pfd) => {
                        let st = match fstat_fd(pfd.as_raw_fd()) {
                            Ok(s) => s,
                            Err(e) => {
                                best_err.get_or_insert(e);
                                continue;
                            }
                        };
                        if host_key.is_none_or(|k| (st.st_dev, st.st_ino) == k) {
                            return Ok((root_idx, rel, pfd, g0));
                        }
                        if wait_on_rename
                            && (self.roots[root_idx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0)
                        {
                            changed_root = Some(root_idx);
                        }
                        best_err.get_or_insert(LINUX_ENOENT);
                    }
                    Err(e) => {
                        if wait_on_rename
                            && (self.roots[root_idx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0)
                        {
                            changed_root = Some(root_idx);
                        }
                        if best_err.is_none() || (best_err == Some(LINUX_ENOENT) && e != LINUX_ENOENT) {
                            best_err = Some(e);
                        }
                    }
                }
            }
            let Some(ridx) = changed_root else {
                break;
            };
            self.roots[ridx].wait_ns_even(Duration::from_millis(50));
        }
        Err(best_err.unwrap_or(LINUX_ENOENT))
    }

    /// Opens `rel_dir` under `roots[root_idx]` for traversal (`*at` syscalls)
    /// without following any symlink in any component inside the share. Uses
    /// `O_SEARCH` so search-only (`0311`/`0111`) directories remain traversable.
    fn open_dir_confined(&self, root_idx: usize, rel_dir: &Path) -> Result<Arc<OwnedFd>, i32> {
        let rfd = self.root_fd(root_idx)?;
        if rel_dir.as_os_str().is_empty() {
            return Ok(rfd);
        }
        let cs = cstr_path(rel_dir)?;
        let fd = unsafe {
            libc::openat(
                rfd.as_raw_fd(),
                cs.as_ptr(),
                MAC_O_SEARCH | MAC_O_NOFOLLOW_ANY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT)));
        }
        Ok(Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Opens `rel_dir` readable (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY`) for
    /// directory listing (`fdopendir`) and `fsync`.
    fn open_dir_readable_confined(&self, root_idx: usize, rel_dir: &Path) -> Result<Arc<OwnedFd>, i32> {
        let rfd = self.root_fd(root_idx)?;
        if rel_dir.as_os_str().is_empty() {
            return Ok(rfd);
        }
        let cs = cstr_path(rel_dir)?;
        let fd = unsafe {
            libc::openat(
                rfd.as_raw_fd(),
                cs.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | MAC_O_NOFOLLOW_ANY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT)));
        }
        Ok(Arc::new(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// `lstat` confined to `roots[root_idx]`: refuses symlinks in any parent
    /// component inside the share while inspecting the leaf itself without following it.
    fn lstat_confined(&self, root_idx: usize, rel: &Path) -> Result<libc::stat, i32> {
        let rfd = self.root_fd(root_idx)?;
        if rel.as_os_str().is_empty() {
            return fstat_fd(rfd.as_raw_fd());
        }
        let (parent, leaf) = split_parent_leaf(rel).ok_or(LINUX_EINVAL)?;
        let pfd = self.open_dir_confined(root_idx, parent)?;
        let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
        }
        Ok(st)
    }

    /// Finds the first live alias of `nodeid` whose confined `lstat` matches
    /// `host_key` (if known), retrying across concurrent renames. Prevents stale
    /// or replaced aliases from hijacking `READLINK`, `LINK`, `ACCESS`, `SETATTR`,
    /// `XATTR`, or `STATFS`.
    fn resolve_verified_alias(&self, nodeid: u64, req_epoch: u64) -> Result<(usize, PathBuf, libc::stat), i32> {
        let mut best_err: Option<i32> = None;
        for _attempt in 0..16 {
            let (aliases, host_key) = {
                let st = self.state();
                if st.epoch != req_epoch {
                    return Err(LINUX_ESTALE);
                }
                let e = st.live_entry(nodeid)?;
                let with_gen: Vec<(usize, PathBuf, u64)> = e
                    .paths
                    .iter()
                    .map(|(ridx, rel)| (*ridx, rel.clone(), self.roots[*ridx].ns_gen.load(Ordering::Acquire)))
                    .collect();
                (with_gen, e.host_key)
            };
            if aliases.is_empty() {
                return Err(LINUX_ENOENT);
            }
            let mut changed_root: Option<usize> = None;
            for (ridx, rel, g0) in aliases {
                match self.lstat_confined(ridx, &rel) {
                    Ok(st) => {
                        if host_key.is_none_or(|k| (st.st_dev, st.st_ino) == k) {
                            return Ok((ridx, rel, st));
                        }
                        if self.roots[ridx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0 {
                            changed_root = Some(ridx);
                        }
                        if best_err.is_none() {
                            best_err = Some(LINUX_ENOENT);
                        }
                    }
                    Err(e) => {
                        if self.roots[ridx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0 {
                            changed_root = Some(ridx);
                        }
                        if best_err.is_none() || (best_err == Some(LINUX_ENOENT) && e != LINUX_ENOENT) {
                            best_err = Some(e);
                        }
                    }
                }
            }
            let Some(ridx) = changed_root else {
                break;
            };
            self.roots[ridx].wait_ns_even(Duration::from_millis(50));
        }
        Err(best_err.unwrap_or(LINUX_ENOENT))
    }

    /// Opens a live cached node without following any symlink inside the share,
    /// without blocking on or waking host FIFO writers, verifying `(st_dev, st_ino)`
    /// matches `host_key` BEFORE applying `O_TRUNC`, and retrying across renames.
    fn open_node_verified(
        &self,
        nodeid: u64,
        mflags: libc::c_int,
        allow_symlink: bool,
        req_epoch: u64,
    ) -> Result<(OwnedFd, libc::stat), i32> {
        let want_trunc = (mflags & libc::O_TRUNC) != 0;
        let extra = if allow_symlink { MAC_O_SYMLINK } else { 0 };
        // Strip `O_NOFOLLOW`: Darwin rejects `O_NOFOLLOW | O_NOFOLLOW_ANY` with
        // EINVAL, while `O_NOFOLLOW_ANY` already rejects symlinks in every
        // component (including the leaf when `allow_symlink` is false).
        let open_flags = (mflags & !(libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW))
            | MAC_O_NOFOLLOW_ANY
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC
            | extra;
        // For metadata/xattr callers (`allow_symlink == true`), refuse opening
        // FIFOs and sockets with `EOPNOTSUPP` so callers fall back to confined
        // path syscalls without waking a host FIFO writer. For regular opens,
        // refuse with `ENXIO`.
        let special_err = if allow_symlink { LINUX_EOPNOTSUPP } else { LINUX_ENXIO };
        let mut best_err: Option<i32> = None;
        let record_err = |best: &mut Option<i32>, e: i32| {
            if best.is_none() || (*best == Some(LINUX_ENOENT) && e != LINUX_ENOENT) {
                *best = Some(e);
            }
        };
        for _attempt in 0..16 {
            let (aliases, host_key) = {
                let st = self.state();
                if st.epoch != req_epoch {
                    return Err(LINUX_ESTALE);
                }
                let e = st.live_entry(nodeid)?;
                let with_gen: Vec<(usize, PathBuf, u64)> = e
                    .paths
                    .iter()
                    .map(|(ridx, rel)| (*ridx, rel.clone(), self.roots[*ridx].ns_gen.load(Ordering::Acquire)))
                    .collect();
                (with_gen, e.host_key)
            };
            if aliases.is_empty() {
                return Err(LINUX_ENOENT);
            }
            let mut changed_root: Option<usize> = None;
            for (root_idx, rel, g0) in aliases {
                // Fail closed if `lstat_confined` fails or sees a mismatched
                // inode, so we never fall through to `openat` on an unverified
                // path that could be a FIFO.
                let pre_st = match self.lstat_confined(root_idx, &rel) {
                    Ok(s) => s,
                    Err(e) => {
                        if self.roots[root_idx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0 {
                            changed_root = Some(root_idx);
                        }
                        record_err(&mut best_err, e);
                        continue;
                    }
                };
                if let Some(k) = host_key
                    && (pre_st.st_dev, pre_st.st_ino) != k
                {
                    if self.roots[root_idx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0 {
                        changed_root = Some(root_idx);
                    }
                    record_err(&mut best_err, LINUX_ENOENT);
                    continue;
                }
                let pre_type = pre_st.st_mode & libc::S_IFMT;
                if pre_type == libc::S_IFIFO || pre_type == libc::S_IFSOCK {
                    record_err(&mut best_err, special_err);
                    continue;
                }
                let rfd = match self.root_fd(root_idx) {
                    Ok(fd) => fd,
                    Err(e) => {
                        record_err(&mut best_err, e);
                        continue;
                    }
                };
                let cs = rel_cstr(&rel)?;
                let fd = unsafe { libc::openat(rfd.as_raw_fd(), cs.as_ptr(), open_flags) };
                if fd < 0 {
                    if self.roots[root_idx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0 {
                        changed_root = Some(root_idx);
                    }
                    record_err(
                        &mut best_err,
                        macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)),
                    );
                    continue;
                }
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                let mut st = match fstat_fd(owned.as_raw_fd()) {
                    Ok(s) => s,
                    Err(e) => {
                        record_err(&mut best_err, e);
                        continue;
                    }
                };
                if let Some(k) = host_key
                    && (st.st_dev, st.st_ino) != k
                {
                    if self.roots[root_idx].ns_gen.load(Ordering::Acquire) != g0 || (g0 & 1) != 0 {
                        changed_root = Some(root_idx);
                    }
                    record_err(&mut best_err, LINUX_ENOENT);
                    continue;
                }
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFIFO || ftype == libc::S_IFSOCK {
                    record_err(&mut best_err, special_err);
                    continue;
                }
                if want_trunc {
                    if unsafe { libc::ftruncate(owned.as_raw_fd(), 0) } != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    if let Ok(after) = fstat_fd(owned.as_raw_fd()) {
                        st = after;
                        let mut guard = self.state();
                        if guard.epoch == req_epoch {
                            guard.refresh_host_key(nodeid, &st);
                        }
                    }
                }
                return Ok((owned, st));
            }
            let Some(ridx) = changed_root else {
                break;
            };
            self.roots[ridx].wait_ns_even(Duration::from_millis(50));
        }
        Err(best_err.unwrap_or(LINUX_ENOENT))
    }

    fn xattr_target(&self, nodeid: u64, req_epoch: u64) -> Result<XattrTarget, i32> {
        let open_fd = {
            let st = self.state();
            if st.epoch != req_epoch {
                return Err(LINUX_ESTALE);
            }
            st.any_open_fd_for_node(nodeid, false)
        };
        if let Some(fd) = open_fd {
            return Ok(XattrTarget::Fd(fd));
        }
        match self.open_node_verified(nodeid, libc::O_RDONLY, true, req_epoch) {
            Ok((fd, _st)) => Ok(XattrTarget::Fd(Arc::new(fd))),
            Err(e) if e == LINUX_EACCES || e == LINUX_EOPNOTSUPP => {
                let (root_idx, rel, _st) = self.resolve_verified_alias(nodeid, req_epoch)?;
                let (_rfd, canon) = self.opened_root(root_idx)?;
                // Fail closed if we cannot obtain a symlink-free canonical root
                // path via F_GETPATH, so XATTR_NOFOLLOW_ANY always enforces
                // kernel-side parent confinement without TOCTOU.
                let cdir = canon.ok_or(LINUX_EACCES)?;
                let full = if rel.as_os_str().is_empty() { cdir } else { cdir.join(&rel) };
                Ok(XattrTarget::ConfinedPath(full, libc::XATTR_NOFOLLOW | MAC_XATTR_NOFOLLOW_ANY))
            }
            Err(e) => Err(e),
        }
    }

    fn snapshot_dir(&self, nodeid: u64, req_epoch: u64) -> Result<Vec<DirEntrySnap>, i32> {
        let mut entries = Vec::new();
        if nodeid == ROOT_INODE {
            entries.push(DirEntrySnap {
                name: b".".to_vec(),
                ino: ROOT_INODE,
                dtype: libc::DT_DIR as u32,
                rel: None,
                stat: None,
            });
            entries.push(DirEntrySnap {
                name: b"..".to_vec(),
                ino: ROOT_INODE,
                dtype: libc::DT_DIR as u32,
                rel: None,
                stat: None,
            });
            for (idx, r) in self.roots.iter().enumerate() {
                let fd = r
                    .opened
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .map(|o| Arc::clone(&o.fd));
                let st = fd.as_ref().and_then(|f| fstat_fd(f.as_raw_fd()).ok());
                let d_ino = st.map(|s| self.guest_ino(&s)).unwrap_or(r.ino);
                entries.push(DirEntrySnap {
                    name: r.name.as_bytes().to_vec(),
                    ino: d_ino,
                    dtype: libc::DT_DIR as u32,
                    rel: Some((idx, PathBuf::new())),
                    stat: st,
                });
            }
        } else {
            let (root_idx, dir_rel, dir_st) = self.resolve_verified_alias(nodeid, req_epoch)?;
            let dir_ino = self.guest_ino(&dir_st);
            // Open a fresh independent directory description via `openat(dfd, ".")`
            // (never `dup(dfd)`, which shares the long-lived share root's file offset
            // and would make the second listing of a share root come back empty).
            let dfd = self.open_dir_readable_confined(root_idx, &dir_rel)?;
            let list_fd = unsafe {
                libc::openat(
                    dfd.as_raw_fd(),
                    c".".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if list_fd < 0 {
                return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
            }
            let dirp = unsafe { libc::fdopendir(list_fd) };
            if dirp.is_null() {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOTDIR);
                unsafe { libc::close(list_fd) };
                return Err(macos_to_linux_errno(err));
            }
            entries.push(DirEntrySnap {
                name: b".".to_vec(),
                ino: dir_ino,
                dtype: libc::DT_DIR as u32,
                rel: None,
                stat: None,
            });
            entries.push(DirEntrySnap {
                name: b"..".to_vec(),
                ino: dir_ino,
                dtype: libc::DT_DIR as u32,
                rel: None,
                stat: None,
            });
            loop {
                unsafe { *libc::__error() = 0 };
                let dent = unsafe { libc::readdir(dirp) };
                if dent.is_null() {
                    let err = unsafe { *libc::__error() };
                    if err != 0 {
                        unsafe { libc::closedir(dirp) };
                        return Err(macos_to_linux_errno(err));
                    }
                    break;
                }
                let name_bytes = unsafe {
                    let d = &*dent;
                    let len = (d.d_namlen as usize).min(d.d_name.len());
                    std::slice::from_raw_parts(d.d_name.as_ptr().cast::<u8>(), len).to_vec()
                };
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let Ok(leaf_cs) = CString::new(name_bytes.as_slice()) else {
                    continue;
                };
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(dfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
                    let fname = OsStr::from_bytes(&name_bytes);
                    let child_rel = if dir_rel.as_os_str().is_empty() {
                        PathBuf::from(fname)
                    } else {
                        dir_rel.join(fname)
                    };
                    entries.push(DirEntrySnap {
                        name: name_bytes,
                        ino: self.guest_ino(&st),
                        dtype: dtype_from_mode(u32::from(st.st_mode)),
                        rel: Some((root_idx, child_rel)),
                        stat: Some(st),
                    });
                }
            }
            unsafe { libc::closedir(dirp) };
        }
        Ok(entries)
    }

    #[cfg(test)]
    fn handle_fuse(&self, req: &[u8]) -> Option<Vec<u8>> {
        let epoch = self.state().epoch;
        self.handle_fuse_at_epoch(req, epoch)
    }

    fn handle_fuse_at_epoch(&self, req: &[u8], req_epoch: u64) -> Option<Vec<u8>> {
        if req.len() < 40 {
            return None;
        }
        let opcode = u32::from_le_bytes(req[4..8].try_into().unwrap());
        let unique = u64::from_le_bytes(req[8..16].try_into().unwrap());
        let nodeid = u64::from_le_bytes(req[16..24].try_into().unwrap());
        let caller = Caller {
            uid: u32::from_le_bytes(req[24..28].try_into().unwrap()),
            gid: u32::from_le_bytes(req[28..32].try_into().unwrap()),
        };
        let body = &req[40..];

        // FORGET / BATCH_FORGET have no reply in FUSE.
        if opcode == FUSE_FORGET {
            if body.len() >= 8 {
                let nlookup = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let mut st = self.state();
                if st.epoch == req_epoch {
                    st.forget_one(nodeid, nlookup, &self.roots);
                }
            }
            return None;
        }
        if opcode == FUSE_BATCH_FORGET {
            if body.len() >= 8 {
                let max_entries = (body.len() - 8) / 16;
                let count = (u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize).min(max_entries);
                let mut st = self.state();
                if st.epoch == req_epoch {
                    for i in 0..count {
                        let off = 8 + i * 16;
                        let ino = u64::from_le_bytes(body[off..off + 8].try_into().unwrap());
                        let nl = u64::from_le_bytes(body[off + 8..off + 16].try_into().unwrap());
                        st.forget_one(ino, nl, &self.roots);
                    }
                }
            }
            return None;
        }

        let mut payload = Vec::new();
        let res = self.dispatch(opcode, nodeid, caller, body, req_epoch, &mut payload);
        let err = match res {
            Ok(()) => 0i32,
            Err(e) => {
                payload.clear();
                -e
            }
        };
        let total_len = (16 + payload.len()) as u32;
        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&total_len.to_le_bytes());
        out.extend_from_slice(&err.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(&payload);
        Some(out)
    }

    fn dispatch(
        &self,
        opcode: u32,
        nodeid: u64,
        caller: Caller,
        body: &[u8],
        req_epoch: u64,
        out: &mut Vec<u8>,
    ) -> Result<(), i32> {
        match opcode {
            FUSE_INIT => {
                if body.len() < 16 {
                    return Err(LINUX_EINVAL);
                }
                let guest_minor = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let guest_max_ra = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let guest_flags = u32::from_le_bytes(body[12..16].try_into().unwrap());
                let want = FUSE_ASYNC_READ
                    | FUSE_BIG_WRITES
                    | FUSE_DONT_MASK
                    | FUSE_DO_READDIRPLUS
                    | FUSE_READDIRPLUS_AUTO
                    | FUSE_MAX_PAGES;
                let flags = guest_flags & want;
                let minor = guest_minor.min(FUSE_KERNEL_MINOR_VERSION);

                out.extend_from_slice(&FUSE_KERNEL_VERSION.to_le_bytes());
                out.extend_from_slice(&minor.to_le_bytes());
                out.extend_from_slice(&guest_max_ra.min(1024 * 1024).to_le_bytes()); // max_readahead
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&16u16.to_le_bytes()); // max_background
                out.extend_from_slice(&12u16.to_le_bytes()); // congestion_threshold
                out.extend_from_slice(&(128 * 1024u32).to_le_bytes()); // max_write
                out.extend_from_slice(&1u32.to_le_bytes()); // time_gran
                out.extend_from_slice(&32u16.to_le_bytes()); // max_pages (128 KiB)
                out.extend_from_slice(&0u16.to_le_bytes()); // map_alignment
                out.extend_from_slice(&[0u8; 28]); // flags2 + max_stack_depth + request_timeout + unused
                Ok(())
            }
            FUSE_DESTROY => Ok(()),
            FUSE_LOOKUP => {
                let name = validate_name(body)?;
                for attempt in 0..16 {
                    let (root_idx, child_rel, pfd_opt, g0, m0) = if nodeid == ROOT_INODE {
                        let (ridx, rel, g0, m0) = {
                            let st = self.state();
                            if st.epoch != req_epoch {
                                return Err(LINUX_ESTALE);
                            }
                            let (ridx, rel) = st.resolve_child(nodeid, name, &self.roots)?;
                            let g0 = self.roots[ridx].ns_gen.load(Ordering::Acquire);
                            let m0 = self.roots[ridx].mut_gen.load(Ordering::Acquire);
                            (ridx, rel, g0, m0)
                        };
                        (ridx, rel, None, g0, m0)
                    } else {
                        let (ridx, parent_rel, pfd, g0) = self.open_parent_verified(nodeid, req_epoch)?;
                        let m0 = self.roots[ridx].mut_gen.load(Ordering::Acquire);
                        let rel = if parent_rel.as_os_str().is_empty() {
                            PathBuf::from(name)
                        } else {
                            parent_rel.join(name)
                        };
                        (ridx, rel, Some(pfd), g0, m0)
                    };
                    let st = if let Some(ref pfd) = pfd_opt {
                        let leaf_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                        let mut st: libc::stat = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                        st
                    } else {
                        self.lstat_confined(root_idx, &child_rel)?
                    };
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let (use_root, use_rel) = state.current_child_rel(nodeid, root_idx, child_rel, name);
                    let g1 = self.roots[use_root].ns_gen.load(Ordering::Acquire);
                    let m1 = self.roots[use_root].mut_gen.load(Ordering::Acquire);
                    let rename_raced = use_root != root_idx || g1 != g0 || (g0 & 1) != 0 || (g1 & 1) != 0;
                    if rename_raced || m1 != m0 {
                        if attempt < 15 {
                            drop(state);
                            if (g1 & 1) != 0 {
                                self.roots[use_root].wait_ns_even(Duration::from_millis(50));
                            } else {
                                std::thread::yield_now();
                            }
                            continue;
                        }
                        // Never commit unvalidated stat data across a rename or
                        // concurrent mutation: fail with ESTALE instead of
                        // risking clobbering a newer entry or an active swap.
                        return Err(LINUX_ESTALE);
                    }
                    let ino = state.alloc_or_get_ino_opts(use_root, &st, use_rel, true);
                    drop(state);
                    let attr_ino = self.guest_ino(&st);
                    encode_entry_out(out, ino, attr_ino, &st, caller);
                    return Ok(());
                }
                Err(LINUX_ESTALE)
            }
            FUSE_GETATTR => {
                out.extend_from_slice(&ATTR_TTL_SECS.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // attr_valid_nsec
                out.extend_from_slice(&0u32.to_le_bytes()); // dummy
                if nodeid == ROOT_INODE {
                    encode_root_attr(out, self.roots.len());
                    return Ok(());
                }
                let explicit_fd = if body.len() >= 16 {
                    let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                    let fh = u64::from_le_bytes(body[8..16].try_into().unwrap());
                    if flags & FUSE_GETATTR_FH != 0 {
                        let st = self.state();
                        if st.epoch != req_epoch {
                            return Err(LINUX_ESTALE);
                        }
                        st.open_files
                            .get(&fh)
                            .filter(|of| of.nodeid == nodeid)
                            .map(|of| Arc::clone(&of.fd))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(fd) = explicit_fd {
                    let st = fstat_fd(fd.as_raw_fd())?;
                    let attr_ino = self.guest_ino(&st);
                    encode_fuse_attr(out, attr_ino, &st, caller);
                    return Ok(());
                }
                // Bind outside `if let` so the `FsState` MutexGuard drops BEFORE `fstat_fd`.
                let open_fd = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    st.any_open_fd_for_node(nodeid, false)
                };
                if let Some(fd) = open_fd {
                    let st = fstat_fd(fd.as_raw_fd())?;
                    let attr_ino = self.guest_ino(&st);
                    encode_fuse_attr(out, attr_ino, &st, caller);
                    return Ok(());
                }
                let (_ridx, _rel, st) = self.resolve_verified_alias(nodeid, req_epoch)?;
                let attr_ino = self.guest_ino(&st);
                encode_fuse_attr(out, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_SETATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 88 {
                    return Err(LINUX_EINVAL);
                }
                let valid = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let fh = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u64::from_le_bytes(body[16..24].try_into().unwrap());
                let atime = i64::from_le_bytes(body[32..40].try_into().unwrap());
                let mtime = i64::from_le_bytes(body[40..48].try_into().unwrap());
                let atime_nsec = u32::from_le_bytes(body[56..60].try_into().unwrap());
                let mtime_nsec = u32::from_le_bytes(body[60..64].try_into().unwrap());
                let mode = u32::from_le_bytes(body[68..72].try_into().unwrap());
                let uid = u32::from_le_bytes(body[76..80].try_into().unwrap());
                let gid = u32::from_le_bytes(body[80..84].try_into().unwrap());

                let need_write = valid & FATTR_SIZE != 0;
                let existing_fd = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let explicit = if valid & FATTR_FH != 0 {
                        st.open_files
                            .get(&fh)
                            .filter(|of| of.nodeid == nodeid && (!need_write || of.writable))
                            .map(|of| Arc::clone(&of.fd))
                    } else {
                        None
                    };
                    explicit.or_else(|| st.any_open_fd_for_node(nodeid, need_write))
                };

                let target_fd: Option<Arc<OwnedFd>> = if let Some(fd) = existing_fd {
                    Some(fd)
                } else {
                    let mflags = if need_write { libc::O_WRONLY } else { libc::O_RDONLY };
                    match self.open_node_verified(nodeid, mflags, !need_write, req_epoch) {
                        Ok((fd, _st)) => Some(Arc::new(fd)),
                        Err(e) if !need_write && (e == LINUX_EACCES || e == LINUX_EOPNOTSUPP) => {
                            // Unreadable (`chmod 000`) file or Unix domain socket: fall back to
                            // confined `*at(..., AT_SYMLINK_NOFOLLOW)` after verifying host_key.
                            None
                        }
                        Err(e) => return Err(e),
                    }
                };

                let times_opt = if valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW) != 0 {
                    Some([
                        if valid & FATTR_ATIME_NOW != 0 {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW as libc::c_long }
                        } else if valid & FATTR_ATIME != 0 {
                            libc::timespec { tv_sec: atime as libc::time_t, tv_nsec: atime_nsec as libc::c_long }
                        } else {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT as libc::c_long }
                        },
                        if valid & FATTR_MTIME_NOW != 0 {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_NOW as libc::c_long }
                        } else if valid & FATTR_MTIME != 0 {
                            libc::timespec { tv_sec: mtime as libc::time_t, tv_nsec: mtime_nsec as libc::c_long }
                        } else {
                            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT as libc::c_long }
                        },
                    ])
                } else {
                    None
                };

                let st = if let Some(tfd) = target_fd {
                    let raw = tfd.as_raw_fd();
                    if need_write {
                        let rc = unsafe { libc::ftruncate(raw, size as libc::off_t) };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    if valid & FATTR_MODE != 0 {
                        let rc = unsafe { libc::fchmod(raw, (mode & 0o1777) as libc::mode_t) };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    if valid & (FATTR_UID | FATTR_GID) != 0 {
                        let new_uid = if valid & FATTR_UID != 0 { uid } else { u32::MAX };
                        let new_gid = if valid & FATTR_GID != 0 { gid } else { u32::MAX };
                        // Unprivileged macOS daemon cannot chown to arbitrary host uids;
                        // ignore EPERM so guest virtual ownership (kernel patch 0009) works cleanly.
                        let rc = unsafe { libc::fchown(raw, new_uid, new_gid) };
                        if rc != 0 {
                            let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                            if e != libc::EPERM {
                                return Err(macos_to_linux_errno(e));
                            }
                        }
                    }
                    if let Some(times) = &times_opt {
                        let rc = unsafe { libc::futimens(raw, times.as_ptr()) };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    let st = fstat_fd(raw)?;
                    drop(tfd);
                    if need_write {
                        let mut guard = self.state();
                        if guard.epoch == req_epoch {
                            guard.refresh_host_key(nodeid, &st);
                        }
                    }
                    st
                } else {
                    let (root_idx, rel, _st_cur) = self.resolve_verified_alias(nodeid, req_epoch)?;
                    let (parent, leaf) = split_parent_leaf(&rel).ok_or(LINUX_EACCES)?;
                    let pfd = self.open_dir_confined(root_idx, parent)?;
                    let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                    if valid & FATTR_MODE != 0 {
                        let rc = unsafe {
                            libc::fchmodat(pfd.as_raw_fd(), leaf_cs.as_ptr(), (mode & 0o1777) as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW)
                        };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    if valid & (FATTR_UID | FATTR_GID) != 0 {
                        let new_uid = if valid & FATTR_UID != 0 { uid } else { u32::MAX };
                        let new_gid = if valid & FATTR_GID != 0 { gid } else { u32::MAX };
                        let rc = unsafe {
                            libc::fchownat(pfd.as_raw_fd(), leaf_cs.as_ptr(), new_uid, new_gid, libc::AT_SYMLINK_NOFOLLOW)
                        };
                        if rc != 0 {
                            let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                            if e != libc::EPERM {
                                return Err(macos_to_linux_errno(e));
                            }
                        }
                    }
                    if let Some(times) = &times_opt {
                        let rc = unsafe {
                            libc::utimensat(pfd.as_raw_fd(), leaf_cs.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW)
                        };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st_after, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    st_after
                };

                let attr_ino = self.guest_ino(&st);
                out.extend_from_slice(&ATTR_TTL_SECS.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                encode_fuse_attr(out, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_READLINK => {
                let (root_idx, rel, _st) = self.resolve_verified_alias(nodeid, req_epoch)?;
                let (parent, leaf) = split_parent_leaf(&rel).ok_or(LINUX_EINVAL)?;
                let pfd = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let mut buf = vec![0u8; 4096];
                let n = unsafe { libc::readlinkat(pfd.as_raw_fd(), leaf_cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_SYMLINK => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let mut parts = body.split(|&b| b == 0);
                let name = validate_name(parts.next().ok_or(LINUX_EINVAL)?)?;
                let target_bytes = parts.next().ok_or(LINUX_EINVAL)?;
                let target_cs = CString::new(target_bytes).map_err(|_| LINUX_EINVAL)?;
                let (root_idx, parent_rel, pfd, g0) = self.open_parent_verified(nodeid, req_epoch)?;
                let link_rel = if parent_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    parent_rel.join(name)
                };
                let leaf_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::symlinkat(target_cs.as_ptr(), pfd.as_raw_fd(), leaf_cs.as_ptr()) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let ino = {
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let (use_root, use_rel) = state.current_child_rel(nodeid, root_idx, link_rel, name);
                    self.roots[use_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                    let allow_dir_move = use_root == root_idx
                        && (g0 & 1) == 0
                        && self.roots[use_root].ns_gen.load(Ordering::Acquire) == g0;
                    state.alloc_or_get_ino_opts(use_root, &st, use_rel, allow_dir_move)
                };
                let attr_ino = self.guest_ino(&st);
                encode_entry_out(out, ino, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_MKDIR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let mode = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let umask = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let name = validate_name(&body[8..])?;
                let (root_idx, parent_rel, pfd, g0) = self.open_parent_verified(nodeid, req_epoch)?;
                let child_rel = if parent_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    parent_rel.join(name)
                };
                let leaf_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let effective = (mode & !umask) & 0o1777;
                if unsafe { libc::mkdirat(pfd.as_raw_fd(), leaf_cs.as_ptr(), effective as libc::mode_t) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                // Apply exact guest-masked mode so the daemon's host umask does
                // not double-mask permissions (FUSE_DONT_MASK).
                unsafe {
                    let _ = libc::fchmodat(pfd.as_raw_fd(), leaf_cs.as_ptr(), effective as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW);
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let ino = {
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let (use_root, use_rel) = state.current_child_rel(nodeid, root_idx, child_rel, name);
                    self.roots[use_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                    let allow_dir_move = use_root == root_idx
                        && (g0 & 1) == 0
                        && self.roots[use_root].ns_gen.load(Ordering::Acquire) == g0;
                    state.alloc_or_get_ino_opts(use_root, &st, use_rel, allow_dir_move)
                };
                let attr_ino = self.guest_ino(&st);
                encode_entry_out(out, ino, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_MKNOD => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 17 {
                    return Err(LINUX_EINVAL);
                }
                let mode = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let umask = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let name = validate_name(&body[16..])?;
                let (root_idx, parent_rel, pfd, g0) = self.open_parent_verified(nodeid, req_epoch)?;
                let child_rel = if parent_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    parent_rel.join(name)
                };
                let leaf_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let effective = (mode & !umask) & 0o1777;
                let ftype = mode & u32::from(libc::S_IFMT);
                if ftype == u32::from(libc::S_IFIFO) {
                    let Some(mkfifoat) = mkfifoat_fn() else {
                        return Err(LINUX_ENOSYS);
                    };
                    let rc = unsafe { mkfifoat(pfd.as_raw_fd(), leaf_cs.as_ptr(), effective as libc::mode_t) };
                    if rc != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    unsafe {
                        let _ = libc::fchmodat(pfd.as_raw_fd(), leaf_cs.as_ptr(), effective as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW);
                    }
                } else if ftype == 0 || ftype == u32::from(libc::S_IFREG) {
                    let fd = unsafe {
                        libc::openat(
                            pfd.as_raw_fd(),
                            leaf_cs.as_ptr(),
                            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                            effective as libc::c_uint,
                        )
                    };
                    if fd < 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    unsafe {
                        let _ = libc::fchmod(fd, effective as libc::mode_t);
                        libc::close(fd);
                    }
                } else if ftype == u32::from(libc::S_IFCHR) || ftype == u32::from(libc::S_IFBLK) {
                    return Err(LINUX_EPERM);
                } else {
                    return Err(LINUX_EOPNOTSUPP);
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let ino = {
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let (use_root, use_rel) = state.current_child_rel(nodeid, root_idx, child_rel, name);
                    self.roots[use_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                    let allow_dir_move = use_root == root_idx
                        && (g0 & 1) == 0
                        && self.roots[use_root].ns_gen.load(Ordering::Acquire) == g0;
                    state.alloc_or_get_ino_opts(use_root, &st, use_rel, allow_dir_move)
                };
                let attr_ino = self.guest_ino(&st);
                encode_entry_out(out, ino, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_UNLINK => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let name = validate_name(body)?;
                let (root_idx, parent_rel, pfd, _) = self.open_parent_verified(nodeid, req_epoch)?;
                let child_rel = if parent_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    parent_rel.join(name)
                };
                let leaf_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let mut st_before_raw: libc::stat = unsafe { std::mem::zeroed() };
                let st_before = (unsafe {
                    libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st_before_raw, libc::AT_SYMLINK_NOFOLLOW)
                } == 0)
                    .then_some(st_before_raw);
                if unsafe { libc::unlinkat(pfd.as_raw_fd(), leaf_cs.as_ptr(), 0) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let mut state = self.state();
                if state.epoch == req_epoch {
                    let (use_root, use_rel) = state.current_child_rel(nodeid, root_idx, child_rel, name);
                    self.roots[use_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                    let matches_unlinked = match (state.path_to_ino.get(&(use_root, use_rel.clone())), st_before) {
                        (Some(&ino), Some(stb)) => state
                            .inodes
                            .get(&ino)
                            .is_none_or(|e| e.host_key.is_none_or(|k| k == (stb.st_dev, stb.st_ino))),
                        _ => true,
                    };
                    if matches_unlinked && let Some(ino) = state.index_remove_path(use_root, &use_rel) {
                        let no_aliases_left = state.inodes.get(&ino).is_none_or(|e| e.paths.is_empty());
                        if no_aliases_left && st_before.is_none_or(|st| st.st_nlink <= 1) {
                            state.mark_node_dead(ino);
                        }
                    }
                }
                Ok(())
            }
            FUSE_RMDIR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let name = validate_name(body)?;
                let (root_idx, parent_rel, pfd, _) = self.open_parent_verified(nodeid, req_epoch)?;
                let child_rel = if parent_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    parent_rel.join(name)
                };
                let leaf_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let mut st_before_raw: libc::stat = unsafe { std::mem::zeroed() };
                let expected_key = (unsafe {
                    libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut st_before_raw, libc::AT_SYMLINK_NOFOLLOW)
                } == 0)
                    .then_some((st_before_raw.st_dev, st_before_raw.st_ino));
                if unsafe { libc::unlinkat(pfd.as_raw_fd(), leaf_cs.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let mut state = self.state();
                if state.epoch == req_epoch {
                    let (use_root, use_rel) = state.current_child_rel(nodeid, root_idx, child_rel, name);
                    self.roots[use_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                    state.mark_subtree_dead_matching(use_root, &use_rel, None, expected_key);
                }
                Ok(())
            }
            FUSE_RENAME | FUSE_RENAME2 => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let hdr_sz = if opcode == FUSE_RENAME2 { 16 } else { 8 };
                if body.len() <= hdr_sz {
                    return Err(LINUX_EINVAL);
                }
                let newdir = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let flags = if opcode == FUSE_RENAME2 {
                    u32::from_le_bytes(body[8..12].try_into().unwrap())
                } else {
                    0
                };
                if newdir == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let unsupported = flags & !(LINUX_RENAME_NOREPLACE | LINUX_RENAME_EXCHANGE);
                if unsupported != 0 {
                    // Return EINVAL (not ENOSYS) so the Linux FUSE client does
                    // not permanently disable FUSE_RENAME2 for the whole mount.
                    return Err(LINUX_EINVAL);
                }
                if (flags & LINUX_RENAME_NOREPLACE != 0) && (flags & LINUX_RENAME_EXCHANGE != 0) {
                    return Err(LINUX_EINVAL);
                }
                let mut parts = body[hdr_sz..].split(|&b| b == 0);
                let oldname = validate_name(parts.next().ok_or(LINUX_EINVAL)?)?;
                let newname = validate_name(parts.next().ok_or(LINUX_EINVAL)?)?;
                let (old_root, old_parent_rel, old_pfd, new_root, new_parent_rel, new_pfd, _rmu1, _rmu2, _ns_guard) = {
                    let mut attempt = 0usize;
                    loop {
                        let (old_root_hint, new_root_hint) = {
                            let st = self.state();
                            if st.epoch != req_epoch {
                                return Err(LINUX_ESTALE);
                            }
                            let (or, _) = st.resolve_child(nodeid, oldname, &self.roots)?;
                            let (nr, _) = st.resolve_child(newdir, newname, &self.roots)?;
                            (or, nr)
                        };
                        // Serialize overlapping renames within the affected share root(s)
                        // in ascending root index order so dead remote mounts never block
                        // unrelated share roots and concurrent renames never interleave.
                        let (rmu1, rmu2) = if old_root_hint == new_root_hint {
                            (self.roots[old_root_hint].rename_mu.lock().unwrap_or_else(|e| e.into_inner()), None)
                        } else {
                            let lo = old_root_hint.min(new_root_hint);
                            let hi = old_root_hint.max(new_root_hint);
                            (
                                self.roots[lo].rename_mu.lock().unwrap_or_else(|e| e.into_inner()),
                                Some(self.roots[hi].rename_mu.lock().unwrap_or_else(|e| e.into_inner())),
                            )
                        };
                        let ns_guard = NsGenGuard::enter(&self.roots, old_root_hint, new_root_hint);
                        let (old_root, old_parent_rel, old_pfd, _) =
                            self.open_parent_verified_nowait(nodeid, req_epoch)?;
                        let (new_root, new_parent_rel, new_pfd, _) =
                            self.open_parent_verified_nowait(newdir, req_epoch)?;
                        if old_root == old_root_hint && new_root == new_root_hint {
                            break (
                                old_root,
                                old_parent_rel,
                                old_pfd,
                                new_root,
                                new_parent_rel,
                                new_pfd,
                                rmu1,
                                rmu2,
                                ns_guard,
                            );
                        }
                        drop(ns_guard);
                        drop(rmu2);
                        drop(rmu1);
                        attempt += 1;
                        if attempt >= 3 {
                            return Err(LINUX_EAGAIN);
                        }
                    }
                };
                let old_rel = if old_parent_rel.as_os_str().is_empty() {
                    PathBuf::from(oldname)
                } else {
                    old_parent_rel.join(oldname)
                };
                let new_rel = if new_parent_rel.as_os_str().is_empty() {
                    PathBuf::from(newname)
                } else {
                    new_parent_rel.join(newname)
                };
                let (pre_old_ino, pre_new_ino) = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    (
                        st.path_to_ino.get(&(old_root, old_rel.clone())).copied(),
                        st.path_to_ino.get(&(new_root, new_rel.clone())).copied(),
                    )
                };
                let old_cs = CString::new(oldname.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let new_cs = CString::new(newname.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let mut old_st_raw: libc::stat = unsafe { std::mem::zeroed() };
                let old_st = (unsafe {
                    libc::fstatat(old_pfd.as_raw_fd(), old_cs.as_ptr(), &mut old_st_raw, libc::AT_SYMLINK_NOFOLLOW)
                } == 0)
                    .then_some(old_st_raw);
                let mut new_st_raw: libc::stat = unsafe { std::mem::zeroed() };
                let new_st = (unsafe {
                    libc::fstatat(new_pfd.as_raw_fd(), new_cs.as_ptr(), &mut new_st_raw, libc::AT_SYMLINK_NOFOLLOW)
                } == 0)
                    .then_some(new_st_raw);
                let same_inode = matches!(
                    (old_st, new_st),
                    (Some(a), Some(b))
                        if a.st_dev == b.st_dev
                            && a.st_ino == b.st_ino
                            && !is_msdos_empty_file(&a)
                            && ((old_root == new_root && old_rel == new_rel) || a.st_nlink > 1)
                );
                let rc = if flags != 0 {
                    let mut mac_flags: libc::c_uint = 0;
                    if flags & LINUX_RENAME_NOREPLACE != 0 {
                        mac_flags |= MAC_RENAME_EXCL;
                    }
                    if flags & LINUX_RENAME_EXCHANGE != 0 {
                        mac_flags |= MAC_RENAME_SWAP;
                    }
                    unsafe { renameatx_np(old_pfd.as_raw_fd(), old_cs.as_ptr(), new_pfd.as_raw_fd(), new_cs.as_ptr(), mac_flags) }
                } else {
                    unsafe { libc::renameat(old_pfd.as_raw_fd(), old_cs.as_ptr(), new_pfd.as_raw_fd(), new_cs.as_ptr()) }
                };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                if same_inode && (flags & LINUX_RENAME_EXCHANGE == 0) {
                    // POSIX rename between two hard links to the same file is a no-op;
                    // keep the live inode untouched.
                    return Ok(());
                }
                self.roots[old_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                if new_root != old_root {
                    self.roots[new_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                }
                let old_key = old_st.map(|s| (s.st_dev, s.st_ino));
                let new_key = new_st.map(|s| (s.st_dev, s.st_ino));
                // Distinguishes a truly post-rename concurrent replacement from
                // both (a) a stale pre-rename cached mapping (`cur == pre`) and
                // (b) a pre-existing uncached host inode populated by a
                // concurrent READDIRPLUS before the rename (`host_key == pre_key`).
                let is_concurrent_newer = |cur: Option<u64>,
                                           pre: Option<u64>,
                                           pre_key: Option<HostKey>,
                                           moved_ino: Option<u64>,
                                           state: &FsState|
                 -> bool {
                    let Some(ino) = cur else { return false };
                    if Some(ino) == pre || (moved_ino.is_some() && Some(ino) == moved_ino) {
                        return false;
                    }
                    if let Some(pk) = pre_key
                        && state.inodes.get(&ino).and_then(|e| e.host_key) == Some(pk)
                    {
                        return false;
                    }
                    true
                };
                if flags & LINUX_RENAME_EXCHANGE != 0 {
                    let (old_ino_opt, new_ino_opt) = {
                        let mut state = self.state();
                        if state.epoch != req_epoch {
                            return Err(LINUX_ESTALE);
                        }
                        let cur_old_ino = state.path_to_ino.get(&(old_root, old_rel.clone())).copied();
                        let cur_new_ino = state.path_to_ino.get(&(new_root, new_rel.clone())).copied();
                        let old_can_swap = !is_concurrent_newer(cur_old_ino, pre_old_ino, old_key, None, &state);
                        let new_can_swap = !is_concurrent_newer(cur_new_ino, pre_new_ino, new_key, None, &state);
                        let old_paths = if old_can_swap { state.collect_cached_subtree(old_root, &old_rel) } else { Vec::new() };
                        let new_paths = if new_can_swap { state.collect_cached_subtree(new_root, &new_rel) } else { Vec::new() };
                        let mut swap_entries = Vec::with_capacity(old_paths.len() + new_paths.len());
                        for p in old_paths {
                            if let Some(ino) = state.index_remove_path(old_root, &p) {
                                let dst = if p == old_rel {
                                    new_rel.clone()
                                } else if let Ok(tail) = p.strip_prefix(&old_rel) {
                                    new_rel.join(tail)
                                } else {
                                    continue;
                                };
                                if new_can_swap {
                                    swap_entries.push((ino, new_root, dst));
                                }
                            }
                        }
                        for p in new_paths {
                            if let Some(ino) = state.index_remove_path(new_root, &p) {
                                let dst = if p == new_rel {
                                    old_rel.clone()
                                } else if let Ok(tail) = p.strip_prefix(&new_rel) {
                                    old_rel.join(tail)
                                } else {
                                    continue;
                                };
                                if old_can_swap {
                                    swap_entries.push((ino, old_root, dst));
                                }
                            }
                        }
                        for (ino, dst_root, dst_rel) in swap_entries {
                            state.index_add_path(ino, dst_root, dst_rel);
                        }
                        (
                            state.path_to_ino.get(&(old_root, old_rel.clone())).copied(),
                            state.path_to_ino.get(&(new_root, new_rel.clone())).copied(),
                        )
                    };
                    // Refresh host keys only for FAT32/exFAT empty-file inode churn
                    // (avoiding overwriting a different concurrently created file).
                    if let Some(ino) = old_ino_opt
                        && new_st.is_some_and(|s| is_msdos_empty_file(&s))
                        && let Ok(st) = self.lstat_confined(old_root, &old_rel)
                    {
                        let mut state = self.state();
                        if state.epoch == req_epoch && state.path_to_ino.get(&(old_root, old_rel.clone())) == Some(&ino) {
                            state.refresh_host_key(ino, &st);
                        }
                    }
                    if let Some(ino) = new_ino_opt
                        && old_st.is_some_and(|s| is_msdos_empty_file(&s))
                        && let Ok(st) = self.lstat_confined(new_root, &new_rel)
                    {
                        let mut state = self.state();
                        if state.epoch == req_epoch && state.path_to_ino.get(&(new_root, new_rel.clone())) == Some(&ino) {
                            state.refresh_host_key(ino, &st);
                        }
                    }
                } else {
                    let moved_ino = {
                        let mut state = self.state();
                        if state.epoch != req_epoch {
                            return Err(LINUX_ESTALE);
                        }
                        let cur_old_ino = state.path_to_ino.get(&(old_root, old_rel.clone())).copied();
                        let cur_new_ino = state.path_to_ino.get(&(new_root, new_rel.clone())).copied();
                        let dst_has_newer = is_concurrent_newer(cur_new_ino, pre_new_ino, new_key, pre_old_ino, &state);
                        let src_has_newer = is_concurrent_newer(cur_old_ino, pre_old_ino, old_key, None, &state);
                        if !dst_has_newer {
                            if new_st.is_some_and(|st| (st.st_mode & libc::S_IFMT) != libc::S_IFDIR && st.st_nlink > 1) {
                                let _ = state.index_remove_path(new_root, &new_rel);
                            } else {
                                state.mark_subtree_dead(
                                    new_root,
                                    &new_rel,
                                    Some((old_root, old_rel.as_path())),
                                );
                            }
                        }
                        if !src_has_newer {
                            if dst_has_newer {
                                let old_paths = state.collect_cached_subtree(old_root, &old_rel);
                                for p in old_paths {
                                    let _ = state.index_remove_path(old_root, &p);
                                }
                            } else {
                                state.move_subtree(old_root, &old_rel, new_root, &new_rel);
                            }
                        }
                        state.path_to_ino.get(&(new_root, new_rel.clone())).copied()
                    };
                    if let Some(ino) = moved_ino
                        && old_st.is_some_and(|s| is_msdos_empty_file(&s))
                        && let Ok(st) = self.lstat_confined(new_root, &new_rel)
                    {
                        let mut state = self.state();
                        if state.epoch == req_epoch && state.path_to_ino.get(&(new_root, new_rel.clone())) == Some(&ino) {
                            state.refresh_host_key(ino, &st);
                        }
                    }
                }
                Ok(())
            }
            FUSE_LINK => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let oldnodeid = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let name = validate_name(&body[8..])?;
                let (old_root, old_rel, _st) = self.resolve_verified_alias(oldnodeid, req_epoch)?;
                let (new_root, new_parent_rel, new_pfd, g0) = self.open_parent_verified(nodeid, req_epoch)?;
                let new_rel = if new_parent_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    new_parent_rel.join(name)
                };
                let (old_parent, old_leaf) = split_parent_leaf(&old_rel).ok_or(LINUX_EINVAL)?;
                let old_pfd = self.open_dir_confined(old_root, old_parent)?;
                let old_cs = CString::new(old_leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let new_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::linkat(old_pfd.as_raw_fd(), old_cs.as_ptr(), new_pfd.as_raw_fd(), new_cs.as_ptr(), 0) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(new_pfd.as_raw_fd(), new_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let ino = {
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let (use_root, use_rel) = state.current_child_rel(nodeid, new_root, new_rel, name);
                    self.roots[use_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                    let allow_dir_move = use_root == new_root
                        && (g0 & 1) == 0
                        && self.roots[use_root].ns_gen.load(Ordering::Acquire) == g0;
                    state.alloc_or_get_ino_opts(use_root, &st, use_rel, allow_dir_move)
                };
                let attr_ino = self.guest_ino(&st);
                encode_entry_out(out, ino, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_CREATE => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 17 {
                    return Err(LINUX_EINVAL);
                }
                let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let mode = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let umask = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let name = validate_name(&body[16..])?;
                // Reserve open-file capacity BEFORE creating or truncating any host file.
                let mut reservation = OpenFileReservation::try_reserve(self, req_epoch)?;
                let (root_idx, parent_rel, pfd, g0) = self.open_parent_verified(nodeid, req_epoch)?;
                let child_rel = if parent_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    parent_rel.join(name)
                };
                let leaf_cs = CString::new(name.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
                let existed = unsafe {
                    libc::fstatat(pfd.as_raw_fd(), leaf_cs.as_ptr(), &mut pre_st, libc::AT_SYMLINK_NOFOLLOW)
                } == 0;
                if existed {
                    let pre_type = pre_st.st_mode & libc::S_IFMT;
                    if pre_type == libc::S_IFIFO || pre_type == libc::S_IFSOCK {
                        return Err(LINUX_ENXIO);
                    }
                }
                // Preserve O_APPEND on the host fd so direct append writes
                // (`write(2)`) atomically append past concurrent Mac host writes,
                // while Darwin `pwrite(2)` still honors explicit offsets.
                let base_flags = linux_to_macos_open_flags(flags);
                let writable = (base_flags & libc::O_ACCMODE) != libc::O_RDONLY;
                let append = (flags & LINUX_O_APPEND) != 0;
                let mflags = base_flags | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
                let effective = (mode & !umask) & 0o1777;
                let fd = unsafe { libc::openat(pfd.as_raw_fd(), leaf_cs.as_ptr(), mflags, effective as libc::c_uint) };
                if fd < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let owned = unsafe { OwnedFd::from_raw_fd(fd) };
                let st = fstat_fd(owned.as_raw_fd())?;
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFIFO || ftype == libc::S_IFSOCK {
                    return Err(LINUX_ENXIO);
                }
                if !existed {
                    unsafe {
                        let _ = libc::fchmod(owned.as_raw_fd(), effective as libc::mode_t);
                    }
                }
                if flags & LINUX_O_NONBLOCK == 0 {
                    unsafe {
                        let cur = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
                        if cur >= 0 {
                            let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, cur & !libc::O_NONBLOCK);
                        }
                    }
                }
                let st = fstat_fd(owned.as_raw_fd())?;
                let (ino, fh) = {
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    reservation.consume(&mut state);
                    let (use_root, use_rel) = state.current_child_rel(nodeid, root_idx, child_rel, name);
                    self.roots[use_root].mut_gen.fetch_add(1, Ordering::AcqRel);
                    let allow_dir_move = use_root == root_idx
                        && (g0 & 1) == 0
                        && self.roots[use_root].ns_gen.load(Ordering::Acquire) == g0;
                    let ino = state.alloc_or_get_ino_opts(use_root, &st, use_rel, allow_dir_move);
                    let fh = state.next_fh;
                    state.next_fh += 1;
                    state.open_files.insert(fh, OpenFile { fd: Arc::new(owned), nodeid: ino, writable, append });
                    if let Some(e) = state.inodes.get_mut(&ino) {
                        e.open_fhs.push(fh);
                    }
                    (ino, fh)
                };
                let attr_ino = self.guest_ino(&st);
                encode_entry_out(out, ino, attr_ino, &st, caller);
                out.extend_from_slice(&fh.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // open_flags
                out.extend_from_slice(&0i32.to_le_bytes()); // backing_id
                Ok(())
            }
            FUSE_OPEN => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EISDIR);
                }
                if body.len() < 4 {
                    return Err(LINUX_EINVAL);
                }
                let mut reservation = OpenFileReservation::try_reserve(self, req_epoch)?;
                let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                // Keep O_APPEND on the host fd: direct appends use write(2) for
                // atomic EOF append across host+guest writers, while Darwin
                // pwrite(2) honors explicit offsets for page-cache writeback.
                let mflags = linux_to_macos_open_flags(flags) & !libc::O_CREAT;
                let writable = (mflags & libc::O_ACCMODE) != libc::O_RDONLY;
                let append = (flags & LINUX_O_APPEND) != 0;
                let (owned, _st) = self.open_node_verified(nodeid, mflags, false, req_epoch)?;
                if flags & LINUX_O_NONBLOCK == 0 {
                    unsafe {
                        let cur = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
                        if cur >= 0 {
                            let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, cur & !libc::O_NONBLOCK);
                        }
                    }
                }
                let fh = {
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    reservation.consume(&mut state);
                    let fh = state.next_fh;
                    state.next_fh += 1;
                    state.open_files.insert(fh, OpenFile { fd: Arc::new(owned), nodeid, writable, append });
                    if let Some(e) = state.inodes.get_mut(&nodeid) {
                        e.open_fhs.push(fh);
                    }
                    fh
                };
                out.extend_from_slice(&fh.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0i32.to_le_bytes());
                Ok(())
            }
            FUSE_READ => {
                if body.len() < 20 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let fd = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    st.open_files.get(&fh).ok_or(LINUX_EBADF)?.fd.clone()
                };
                let cap = size.min(1024 * 1024);
                let start = out.len();
                out.resize(start + cap, 0);
                let n = match pread_retry(fd.as_raw_fd(), &mut out[start..start + cap], offset) {
                    Ok(n) => n,
                    Err(e) => {
                        out.truncate(start);
                        return Err(e);
                    }
                };
                out.truncate(start + n);
                Ok(())
            }
            FUSE_WRITE => {
                if body.len() < 40 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let write_flags = u32::from_le_bytes(body[20..24].try_into().unwrap());
                let req_flags = u32::from_le_bytes(body[32..36].try_into().unwrap());
                let data = body.get(40..40 + size).ok_or(LINUX_EINVAL)?;
                let (fd, of_nodeid, of_append) = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let of = st.open_files.get(&fh).ok_or(LINUX_EBADF)?;
                    (Arc::clone(&of.fd), of.nodeid, of.append)
                };
                // Linux sends current `file->f_flags` in `fuse_write_in.flags`
                // on non-cache writes, so deciding from `req_flags` honors both
                // setting and clearing `O_APPEND` via `fcntl(F_SETFL)`.
                let is_cache_write = (write_flags & FUSE_WRITE_CACHE) != 0;
                let want_append = !is_cache_write && (req_flags & LINUX_O_APPEND) != 0;
                let n = if want_append {
                    if !of_append {
                        let cur = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
                        if cur < 0 {
                            return Err(macos_to_linux_errno(
                                io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO),
                            ));
                        }
                        if (cur & libc::O_APPEND) == 0
                            && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, cur | libc::O_APPEND) } != 0
                        {
                            return Err(macos_to_linux_errno(
                                io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO),
                            ));
                        }
                        let mut st = self.state();
                        if st.epoch == req_epoch
                            && let Some(of) = st.open_files.get_mut(&fh)
                        {
                            of.append = true;
                        }
                    }
                    write_retry(fd.as_raw_fd(), data)?
                } else {
                    pwrite_retry(fd.as_raw_fd(), data, offset)?
                };
                if n > 0
                    && let Ok(st) = fstat_fd(fd.as_raw_fd())
                {
                    let mut guard = self.state();
                    if guard.epoch == req_epoch {
                        guard.refresh_host_key(of_nodeid, &st);
                    }
                }
                out.extend_from_slice(&(n as u32).to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                Ok(())
            }
            FUSE_FLUSH => Ok(()),
            FUSE_FSYNC => {
                if body.len() < 8 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let fd = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    st.open_files.get(&fh).ok_or(LINUX_EBADF)?.fd.clone()
                };
                fsync_retry(fd.as_raw_fd())?;
                Ok(())
            }
            FUSE_FSYNCDIR => {
                if body.len() < 8 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let dir_nodeid = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    st.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.nodeid
                };
                if dir_nodeid != ROOT_INODE {
                    let (root_idx, rel, _st) = self.resolve_verified_alias(dir_nodeid, req_epoch)?;
                    let dfd = self.open_dir_readable_confined(root_idx, &rel)?;
                    fsync_retry(dfd.as_raw_fd())?;
                }
                Ok(())
            }
            FUSE_RELEASE => {
                if body.len() >= 8 {
                    let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    let removed = {
                        let mut state = self.state();
                        if state.epoch != req_epoch {
                            return Err(LINUX_ESTALE);
                        }
                        let of = state.open_files.remove(&fh);
                        if let Some(ref of) = of
                            && let Some(e) = state.inodes.get_mut(&of.nodeid)
                        {
                            e.open_fhs.retain(|&h| h != fh);
                            if e.nlookup == 0 && e.open_fhs.is_empty() {
                                state.forget_one(of.nodeid, 0, &self.roots);
                            }
                        }
                        of
                    };
                    // Drop the Arc<OwnedFd> outside the state lock so close(2) never blocks it.
                    drop(removed);
                }
                Ok(())
            }
            FUSE_OPENDIR => {
                {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    if st.open_dirs.len() >= self.max_open_dirs {
                        return Err(LINUX_EMFILE);
                    }
                }
                if nodeid != ROOT_INODE {
                    let (_root_idx, _rel, st) = self.resolve_verified_alias(nodeid, req_epoch)?;
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        return Err(macos_to_linux_errno(libc::ENOTDIR));
                    }
                }
                let fh = {
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    if state.open_dirs.len() >= self.max_open_dirs {
                        return Err(LINUX_EMFILE);
                    }
                    let fh = state.next_fh;
                    state.next_fh += 1;
                    // Snapshot lazily on READDIR/READDIRPLUS(offset == 0) so
                    // concurrent creates between OPENDIR and getdents are never
                    // missed or stamped into the guest's readdir snapshot cache.
                    state.open_dirs.insert(fh, OpenDir { nodeid, snap: Arc::new(Vec::new()) });
                    fh
                };
                out.extend_from_slice(&fh.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0i32.to_le_bytes());
                Ok(())
            }
            FUSE_READDIR | FUSE_READDIRPLUS => {
                if body.len() < 20 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap()) as usize;
                let max_size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let plus = opcode == FUSE_READDIRPLUS;
                let fresh_snapshot = offset == 0;
                let snap_gens: Vec<(u64, u64)> = if fresh_snapshot {
                    self.roots
                        .iter()
                        .map(|r| (r.ns_gen.load(Ordering::Acquire), r.mut_gen.load(Ordering::Acquire)))
                        .collect()
                } else {
                    Vec::new()
                };
                let (dir_nodeid, snap) = if fresh_snapshot {
                    let dir_nodeid = {
                        let st = self.state();
                        if st.epoch != req_epoch {
                            return Err(LINUX_ESTALE);
                        }
                        st.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.nodeid
                    };
                    let fresh = Arc::new(self.snapshot_dir(dir_nodeid, req_epoch)?);
                    let mut state = self.state();
                    if state.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let od = state.open_dirs.get_mut(&fh).ok_or(LINUX_EBADF)?;
                    od.snap = Arc::clone(&fresh);
                    (dir_nodeid, fresh)
                } else {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let od = st.open_dirs.get(&fh).ok_or(LINUX_EBADF)?;
                    (od.nodeid, Arc::clone(&od.snap))
                };
                // For non-root READDIRPLUS batches that need live re-statting
                // (e.g. offset > 0 or after a mutation), open `dir_nodeid` by its
                // verified current alias once per batch so renames of the
                // directory or an ancestor never cause dropped entries or
                // cross-directory stat confusion.
                type VerifiedParent = (usize, PathBuf, Arc<OwnedFd>, u64);
                let mut live_dir: Option<Result<VerifiedParent, i32>> = None;
                let mut i = offset;
                while i < snap.len() {
                    let e = &snap[i];
                    let entry_hdr = if plus { 128 + 24 } else { 24 };
                    let rec_len = (entry_hdr + e.name.len() + 7) & !7;
                    if out.len() + rec_len > max_size {
                        break;
                    }
                    let reported_ino = if plus {
                        if let Some((ridx, p)) = &e.rel {
                            // Reuse snapshot stat ONLY on the offset==0 batch that just
                            // took it AND when neither renames nor creates/unlinks ran
                            // on that share root; later batches re-stat live per entry.
                            let snap_gen = snap_gens.get(*ridx).copied();
                            let can_reuse = fresh_snapshot
                                && snap_gen.is_some_and(|(g0, m0)| {
                                    (g0 & 1) == 0
                                        && self.roots[*ridx].ns_gen.load(Ordering::Acquire) == g0
                                        && self.roots[*ridx].mut_gen.load(Ordering::Acquire) == m0
                                });
                            let (use_ridx, child_rel_fallback, st, g_base, m_base) =
                                if can_reuse && let Some(s) = e.stat {
                                    let (g0, m0) = snap_gen.unwrap_or((1, 0));
                                    (*ridx, p.clone(), s, g0, m0)
                                } else if dir_nodeid == ROOT_INODE {
                                    let g_before = self.roots[*ridx].ns_gen.load(Ordering::Acquire);
                                    let m_before = self.roots[*ridx].mut_gen.load(Ordering::Acquire);
                                    let s = match self.lstat_confined(*ridx, p) {
                                        Ok(s) => s,
                                        Err(_) => {
                                            i += 1;
                                            continue;
                                        }
                                    };
                                    (*ridx, p.clone(), s, g_before, m_before)
                                } else {
                                    let dir_res =
                                        live_dir.get_or_insert_with(|| self.open_parent_verified(dir_nodeid, req_epoch));
                                    let (cur_ridx, cur_parent_rel, cur_pfd, _cur_g0) = match dir_res {
                                        Ok(v) => v,
                                        Err(e) => {
                                            if out.is_empty() {
                                                return Err(*e);
                                            }
                                            break;
                                        }
                                    };
                                    let Ok(leaf_cs) = CString::new(e.name.as_slice()) else {
                                        i += 1;
                                        continue;
                                    };
                                    // Sample generation per entry right before `fstatat`
                                    // so an unrelated create earlier in the batch does not
                                    // taint subsequent entries.
                                    let g_before = self.roots[*cur_ridx].ns_gen.load(Ordering::Acquire);
                                    let m_before = self.roots[*cur_ridx].mut_gen.load(Ordering::Acquire);
                                    let mut s: libc::stat = unsafe { std::mem::zeroed() };
                                    if unsafe {
                                        libc::fstatat(
                                            cur_pfd.as_raw_fd(),
                                            leaf_cs.as_ptr(),
                                            &mut s,
                                            libc::AT_SYMLINK_NOFOLLOW,
                                        )
                                    } != 0
                                    {
                                        i += 1;
                                        continue;
                                    }
                                    let fname = OsStr::from_bytes(&e.name);
                                    let rel = if cur_parent_rel.as_os_str().is_empty() {
                                        PathBuf::from(fname)
                                    } else {
                                        cur_parent_rel.join(fname)
                                    };
                                    (*cur_ridx, rel, s, g_before, m_before)
                                };
                            let attr_ino = self.guest_ino(&st);
                            let ino_opt = {
                                let mut state = self.state();
                                if state.epoch != req_epoch {
                                    return Err(LINUX_ESTALE);
                                }
                                let (final_ridx, final_rel) = state.current_child_rel(
                                    dir_nodeid,
                                    use_ridx,
                                    child_rel_fallback,
                                    OsStr::from_bytes(&e.name),
                                );
                                let g_now = self.roots[final_ridx].ns_gen.load(Ordering::Acquire);
                                let m_now = self.roots[final_ridx].mut_gen.load(Ordering::Acquire);
                                let clean = final_ridx == use_ridx
                                    && (g_base & 1) == 0
                                    && g_now == g_base
                                    && m_now == m_base;
                                if clean {
                                    Some(state.alloc_or_get_ino_opts(final_ridx, &st, final_rel, true))
                                } else {
                                    // Entry raced a concurrent rename/create/unlink:
                                    // emit nodeid 0 so Linux returns the dirent and
                                    // issues a fresh LOOKUP instead of risking a stale
                                    // cache overwrite or pathless inode.
                                    None
                                }
                            };
                            if let Some(ino) = ino_opt {
                                encode_entry_out(out, ino, attr_ino, &st, caller);
                            } else {
                                out.extend_from_slice(&[0u8; 128]);
                            }
                            attr_ino
                        } else {
                            // "." and ".." in READDIRPLUS carry zero nodeid so kernel skips lookup ref.
                            out.extend_from_slice(&[0u8; 128]);
                            e.ino
                        }
                    } else {
                        e.ino
                    };
                    let next_off = (i + 1) as u64;
                    out.extend_from_slice(&reported_ino.to_le_bytes());
                    out.extend_from_slice(&next_off.to_le_bytes());
                    out.extend_from_slice(&(e.name.len() as u32).to_le_bytes());
                    out.extend_from_slice(&e.dtype.to_le_bytes());
                    out.extend_from_slice(&e.name);
                    while !out.len().is_multiple_of(8) {
                        out.push(0);
                    }
                    i += 1;
                }
                Ok(())
            }
            FUSE_RELEASEDIR => {
                if body.len() >= 8 {
                    let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    let mut st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let _ = st.open_dirs.remove(&fh);
                }
                Ok(())
            }
            FUSE_STATFS => {
                let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
                let rc = if nodeid != ROOT_INODE
                    && let Ok((ridx, rel, st)) = self.resolve_verified_alias(nodeid, req_epoch)
                {
                    let dir_rel = if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                        rel.as_path()
                    } else {
                        rel.parent().unwrap_or_else(|| Path::new(""))
                    };
                    let dfd = self.open_dir_confined(ridx, dir_rel)?;
                    unsafe { libc::fstatvfs(dfd.as_raw_fd(), &mut sv) }
                } else if let Ok(rfd) = self.root_fd(0) {
                    unsafe { libc::fstatvfs(rfd.as_raw_fd(), &mut sv) }
                } else {
                    let cs = cstr_path(Path::new("/"))?;
                    unsafe { libc::statvfs(cs.as_ptr(), &mut sv) }
                };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&(sv.f_blocks as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_bfree as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_bavail as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_files as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_ffree as u64).to_le_bytes());
                out.extend_from_slice(&(sv.f_bsize as u32).to_le_bytes());
                out.extend_from_slice(&(sv.f_namemax as u32).to_le_bytes());
                out.extend_from_slice(&(sv.f_frsize as u32).to_le_bytes());
                out.extend_from_slice(&[0u8; 28]); // padding + spare[6]
                Ok(())
            }
            FUSE_ACCESS => {
                if nodeid == ROOT_INODE {
                    return Ok(());
                }
                if body.len() < 4 {
                    return Err(LINUX_EINVAL);
                }
                let mask = u32::from_le_bytes(body[0..4].try_into().unwrap()) as libc::c_int;
                let (root_idx, rel, _st) = self.resolve_verified_alias(nodeid, req_epoch)?;
                if rel.as_os_str().is_empty() {
                    let cs = cstr_path(&self.roots[root_idx].dir)?;
                    if unsafe { libc::access(cs.as_ptr(), mask) } != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EACCES)));
                    }
                    return Ok(());
                }
                let (parent, leaf) = split_parent_leaf(&rel).ok_or(LINUX_EINVAL)?;
                let pfd = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::faccessat(pfd.as_raw_fd(), leaf_cs.as_ptr(), mask, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EACCES)));
                }
                Ok(())
            }
            FUSE_FALLOCATE => {
                if body.len() < 28 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let length = u64::from_le_bytes(body[16..24].try_into().unwrap());
                let mode = u32::from_le_bytes(body[24..28].try_into().unwrap());
                let end = offset.checked_add(length).ok_or(LINUX_EFBIG)?;
                let end_off = libc::off_t::try_from(end).map_err(|_| LINUX_EFBIG)?;
                let (fd, of_nodeid) = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    let of = st.open_files.get(&fh).ok_or(LINUX_EBADF)?;
                    (Arc::clone(&of.fd), of.nodeid)
                };
                let raw = fd.as_raw_fd();
                if mode == 0 {
                    // Do not fake mode-0 fallocate via fstat + ftruncate:
                    // ftruncate races with concurrent host appends and does
                    // not reserve physical blocks on Darwin. Return EOPNOTSUPP
                    // so Linux callers (including posix_fallocate) fall back
                    // cleanly, matching Virtualization.framework VirtioFS.
                    let _ = (raw, of_nodeid, end_off);
                    return Err(LINUX_EOPNOTSUPP);
                }
                if mode == (LINUX_FALLOC_FL_PUNCH_HOLE | LINUX_FALLOC_FL_KEEP_SIZE) {
                    let st = fstat_fd(raw)?;
                    let file_size = st.st_size.max(0) as u64;
                    let clamped_end = end.min(file_size);
                    if offset >= clamped_end {
                        return Ok(());
                    }
                    let blk = (st.st_blksize.max(4096) as u64).next_power_of_two();
                    let aligned_start = (offset.saturating_add(blk - 1)) & !(blk - 1);
                    let aligned_end = clamped_end & !(blk - 1);
                    let zero_range = |mut pos: u64, to: u64| -> Result<(), i32> {
                        const ZERO_CHUNK: [u8; 4096] = [0u8; 4096];
                        while pos < to {
                            let step = ((to - pos) as usize).min(ZERO_CHUNK.len());
                            let n = pwrite_retry(raw, &ZERO_CHUNK[..step], pos)?;
                            if n == 0 {
                                return Err(LINUX_EIO);
                            }
                            pos += n as u64;
                        }
                        Ok(())
                    };
                    if aligned_start < aligned_end {
                        // Zero partial leading and trailing edges, punch aligned interior.
                        zero_range(offset, aligned_start)?;
                        let mut arg = Fpunchhole {
                            fp_flags: 0,
                            reserved: 0,
                            fp_offset: aligned_start as libc::off_t,
                            fp_length: (aligned_end - aligned_start) as libc::off_t,
                        };
                        if unsafe { libc::fcntl(raw, libc::F_PUNCHHOLE, &mut arg) } != 0 {
                            let err = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EOPNOTSUPP);
                            if err == libc::EINVAL || err == libc::ENOTSUP || err == libc::EOPNOTSUPP {
                                zero_range(aligned_start, aligned_end)?;
                            } else {
                                return Err(macos_to_linux_errno(err));
                            }
                        }
                        zero_range(aligned_end, clamped_end)?;
                    } else {
                        zero_range(offset, clamped_end)?;
                    }
                    if let Ok(after) = fstat_fd(raw) {
                        let mut guard = self.state();
                        if guard.epoch == req_epoch {
                            guard.refresh_host_key(of_nodeid, &after);
                        }
                    }
                    return Ok(());
                }
                Err(LINUX_EOPNOTSUPP)
            }
            FUSE_LSEEK => {
                if body.len() < 20 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = i64::from_le_bytes(body[8..16].try_into().unwrap());
                let linux_whence = u32::from_le_bytes(body[16..20].try_into().unwrap());
                let mac_whence = match linux_whence {
                    LINUX_SEEK_SET => libc::SEEK_SET,
                    LINUX_SEEK_CUR => libc::SEEK_CUR,
                    LINUX_SEEK_END => libc::SEEK_END,
                    LINUX_SEEK_DATA => libc::SEEK_DATA,
                    LINUX_SEEK_HOLE => libc::SEEK_HOLE,
                    _ => return Err(LINUX_EINVAL),
                };
                let fd = {
                    let st = self.state();
                    if st.epoch != req_epoch {
                        return Err(LINUX_ESTALE);
                    }
                    st.open_files.get(&fh).ok_or(LINUX_EBADF)?.fd.clone()
                };
                let pos = unsafe { libc::lseek(fd.as_raw_fd(), offset as libc::off_t, mac_whence) };
                if pos < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EINVAL)));
                }
                out.extend_from_slice(&(pos as u64).to_le_bytes());
                Ok(())
            }
            FUSE_SETXATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                let linux_flags = u32::from_le_bytes(body[4..8].try_into().unwrap());
                if linux_flags & !(LINUX_XATTR_CREATE | LINUX_XATTR_REPLACE) != 0 {
                    return Err(LINUX_EINVAL);
                }
                let rest = &body[8..];
                let nul = rest.iter().position(|&b| b == 0).ok_or(LINUX_EINVAL)?;
                if nul == 0 {
                    return Err(LINUX_EINVAL);
                }
                let name_cs = CString::new(&rest[..nul]).map_err(|_| LINUX_EINVAL)?;
                let val_start = nul + 1;
                if rest.len() < val_start + size {
                    return Err(LINUX_EINVAL);
                }
                let val = &rest[val_start..val_start + size];
                let mut opts: libc::c_int = 0;
                if linux_flags & LINUX_XATTR_CREATE != 0 {
                    opts |= libc::XATTR_CREATE;
                }
                if linux_flags & LINUX_XATTR_REPLACE != 0 {
                    opts |= libc::XATTR_REPLACE;
                }
                let rc = match self.xattr_target(nodeid, req_epoch)? {
                    XattrTarget::Fd(fd) => unsafe {
                        libc::fsetxattr(fd.as_raw_fd(), name_cs.as_ptr(), val.as_ptr().cast(), val.len(), 0, opts)
                    },
                    XattrTarget::ConfinedPath(path, xflags) => {
                        let path_cs = cstr_path(&path)?;
                        unsafe {
                            libc::setxattr(
                                path_cs.as_ptr(),
                                name_cs.as_ptr(),
                                val.as_ptr().cast(),
                                val.len(),
                                0,
                                opts | xflags,
                            )
                        }
                    }
                };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                Ok(())
            }
            FUSE_GETXATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_ENODATA);
                }
                if body.len() < 9 {
                    return Err(LINUX_EINVAL);
                }
                let size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                let rest = &body[8..];
                let nul = rest.iter().position(|&b| b == 0).ok_or(LINUX_EINVAL)?;
                if nul == 0 {
                    return Err(LINUX_EINVAL);
                }
                let name_cs = CString::new(&rest[..nul]).map_err(|_| LINUX_EINVAL)?;
                let target = self.xattr_target(nodeid, req_epoch)?;
                if size == 0 {
                    let n = match &target {
                        XattrTarget::Fd(fd) => unsafe {
                            libc::fgetxattr(fd.as_raw_fd(), name_cs.as_ptr(), std::ptr::null_mut(), 0, 0, 0)
                        },
                        XattrTarget::ConfinedPath(path, xflags) => {
                            let path_cs = cstr_path(path)?;
                            unsafe {
                                libc::getxattr(
                                    path_cs.as_ptr(),
                                    name_cs.as_ptr(),
                                    std::ptr::null_mut(),
                                    0,
                                    0,
                                    *xflags,
                                )
                            }
                        }
                    };
                    if n < 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    out.extend_from_slice(&(n as u32).to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes());
                    return Ok(());
                }
                let cap = size.min(XATTR_MAX_SIZE);
                let mut buf = vec![0u8; cap];
                let n = match &target {
                    XattrTarget::Fd(fd) => unsafe {
                        libc::fgetxattr(fd.as_raw_fd(), name_cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), 0, 0)
                    },
                    XattrTarget::ConfinedPath(path, xflags) => {
                        let path_cs = cstr_path(path)?;
                        unsafe {
                            libc::getxattr(
                                path_cs.as_ptr(),
                                name_cs.as_ptr(),
                                buf.as_mut_ptr().cast(),
                                buf.len(),
                                0,
                                *xflags,
                            )
                        }
                    }
                };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_LISTXATTR => {
                if nodeid == ROOT_INODE {
                    if body.len() >= 4 && u32::from_le_bytes(body[0..4].try_into().unwrap()) == 0 {
                        out.extend_from_slice(&0u32.to_le_bytes());
                        out.extend_from_slice(&0u32.to_le_bytes());
                    }
                    return Ok(());
                }
                if body.len() < 8 {
                    return Err(LINUX_EINVAL);
                }
                let size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                let target = self.xattr_target(nodeid, req_epoch)?;
                if size == 0 {
                    let n = match &target {
                        XattrTarget::Fd(fd) => unsafe {
                            libc::flistxattr(fd.as_raw_fd(), std::ptr::null_mut(), 0, 0)
                        },
                        XattrTarget::ConfinedPath(path, xflags) => {
                            let path_cs = cstr_path(path)?;
                            unsafe {
                                libc::listxattr(path_cs.as_ptr(), std::ptr::null_mut(), 0, *xflags)
                            }
                        }
                    };
                    if n < 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    out.extend_from_slice(&(n as u32).to_le_bytes());
                    out.extend_from_slice(&0u32.to_le_bytes());
                    return Ok(());
                }
                let cap = size.min(XATTR_MAX_SIZE);
                let mut buf = vec![0u8; cap];
                let n = match &target {
                    XattrTarget::Fd(fd) => unsafe {
                        libc::flistxattr(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                    },
                    XattrTarget::ConfinedPath(path, xflags) => {
                        let path_cs = cstr_path(path)?;
                        unsafe {
                            libc::listxattr(path_cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), *xflags)
                        }
                    }
                };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_REMOVEXATTR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let nul = body.iter().position(|&b| b == 0).ok_or(LINUX_EINVAL)?;
                if nul == 0 {
                    return Err(LINUX_EINVAL);
                }
                let name_cs = CString::new(&body[..nul]).map_err(|_| LINUX_EINVAL)?;
                let rc = match self.xattr_target(nodeid, req_epoch)? {
                    XattrTarget::Fd(fd) => unsafe {
                        libc::fremovexattr(fd.as_raw_fd(), name_cs.as_ptr(), 0)
                    },
                    XattrTarget::ConfinedPath(path, xflags) => {
                        let path_cs = cstr_path(&path)?;
                        unsafe {
                            libc::removexattr(path_cs.as_ptr(), name_cs.as_ptr(), xflags)
                        }
                    }
                };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                Ok(())
            }
            _ => Err(LINUX_ENOSYS),
        }
    }

    fn reset_state(&self, new_epoch: u64) -> Vec<Arc<OwnedFd>> {
        self.state().reset_to_roots(new_epoch, &self.roots)
    }

    fn read_config_impl(&self, offset: u64, size: usize) -> u64 {
        let mut cfg = [0u8; 40];
        cfg[0..36].copy_from_slice(&self.tag);
        cfg[36..40].copy_from_slice(&1u32.to_le_bytes()); // num_request_queues = 1
        let off = offset as usize;
        let mut val = 0u64;
        for i in 0..size.min(8) {
            if let Some(&b) = cfg.get(off + i) {
                val |= (b as u64) << (i * 8);
            }
        }
        val
    }

    fn execute_chain(&self, queue_idx: usize, chain: &[Desc], mem: &GuestMemory, req_epoch: u64) -> Option<Vec<u8>> {
        const MAX_FUSE_IN_BYTES: usize = 1024 * 1024 + 4096;
        if queue_idx > 1 {
            return None;
        }
        let in_buf = super::virtio::read_chain_bounded(chain, mem, MAX_FUSE_IN_BYTES, true)?;
        self.handle_fuse_at_epoch(&in_buf, req_epoch)
    }
}

impl ConcurrentVirtioDevice for VirtioFs {
    fn device_id(&self) -> u32 {
        26
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        // 0 = hiprio, 1 = request queue
        2
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        self.read_config_impl(offset, size)
    }

    fn begin_reset(&self, new_epoch: u64) -> Option<Box<dyn Send>> {
        let drained = self.reset_state(new_epoch);
        (!drained.is_empty()).then(|| Box::new(drained) as Box<dyn Send>)
    }

    fn execute_request(&self, queue_idx: usize, req_bytes: &[u8], epoch: u64) -> Option<Vec<u8>> {
        if queue_idx > 1 {
            return None;
        }
        self.handle_fuse_at_epoch(req_bytes, epoch)
    }
}

impl VirtioDevice for VirtioFs {
    fn device_id(&self) -> u32 {
        26
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        // 0 = hiprio, 1 = request queue
        2
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        self.read_config_impl(offset, size)
    }

    fn reset(&mut self) {
        let next_epoch = self.state().epoch.wrapping_add(1);
        let drained = self.reset_state(next_epoch);
        drop(drained);
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        if queue_idx > 1 {
            return false;
        }
        let epoch = self.state().epoch;
        let mut signaled = false;
        while let Some(head) = q.pop_avail(mem) {
            let chain = q.collect_chain(mem, head);
            let written = self
                .execute_chain(queue_idx, &chain, mem, epoch)
                .map(|reply| super::virtio::write_chain_checked(&chain, mem, &reply).0)
                .unwrap_or(0);
            q.push_used(mem, head, written);
            signaled = true;
        }
        signaled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ShareDir;

    fn make_hdr(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
        let len = (40 + body.len()) as u32;
        let mut v = Vec::with_capacity(len as usize);
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(&opcode.to_le_bytes());
        v.extend_from_slice(&unique.to_le_bytes());
        v.extend_from_slice(&nodeid.to_le_bytes());
        v.extend_from_slice(&[0u8; 16]);
        v.extend_from_slice(body);
        v
    }

    /// Files belong to whoever asks, as Apple's server has it: the one it
    /// looks up, the one it makes, and the attributes read again later.
    #[test]
    fn every_reply_says_the_caller_owns_the_file() {
        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-owner-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), b"x").unwrap();
        let fs = VirtioFs::new(Share { tag: "kiri-mac".to_owned(), dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }] });
        let ask = |opcode, nodeid, uid: u32, gid: u32, body: &[u8]| {
            let mut req = make_hdr(opcode, 1, nodeid, body);
            req[24..28].copy_from_slice(&uid.to_le_bytes());
            req[28..32].copy_from_slice(&gid.to_le_bytes());
            let rep = fs.handle_fuse(&req).unwrap();
            assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "opcode {opcode}");
            rep[16..].to_vec()
        };
        let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
        // fuse_entry_out: 40 bytes, then fuse_attr; fuse_attr_out: 16, then it.
        // uid and gid are 68 and 72 bytes into fuse_attr.
        let owner = |b: &[u8], attr: usize| (u32_at(b, attr + 68), u32_at(b, attr + 72));
        let rep = ask(FUSE_LOOKUP, ROOT_INODE, 0, 0, b"proj\0");
        let proj = u64::from_le_bytes(rep[0..8].try_into().unwrap());
        let rep = ask(FUSE_LOOKUP, proj, 1000, 1001, b"f\0");
        assert_eq!(owner(&rep, 40), (1000, 1001));
        let f = u64::from_le_bytes(rep[0..8].try_into().unwrap());
        assert_eq!(owner(&ask(FUSE_GETATTR, f, 0, 0, &[0u8; 16]), 16), (0, 0));
        assert_eq!(owner(&ask(FUSE_GETATTR, f, 33, 34, &[0u8; 16]), 16), (33, 34));
        let mut mkdir = 0o755u32.to_le_bytes().to_vec();
        mkdir.extend_from_slice(&[0u8; 4]);
        mkdir.extend_from_slice(b"d\0");
        assert_eq!(owner(&ask(FUSE_MKDIR, proj, 5, 6, &mkdir), 40), (5, 6));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn translates_macos_errnos_and_linux_open_flags() {
        assert_eq!(macos_to_linux_errno(libc::ENOTEMPTY), LINUX_ENOTEMPTY);
        assert_eq!(macos_to_linux_errno(libc::EAGAIN), LINUX_EAGAIN);
        assert_eq!(macos_to_linux_errno(libc::ENOSYS), LINUX_ENOSYS);
        let mf = linux_to_macos_open_flags(2 | LINUX_O_CREAT | LINUX_O_TRUNC | LINUX_O_NOFOLLOW);
        assert_ne!(mf & libc::O_RDWR, 0);
        assert_ne!(mf & libc::O_CREAT, 0);
        assert_ne!(mf & libc::O_TRUNC, 0);
        assert_ne!(mf & libc::O_NOFOLLOW, 0);
    }

    #[test]
    fn virtio_fs_virtual_root_lookup_and_read_write_roundtrip() {
        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), b"from-mac").unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        });

        // Lookup synthetic root -> "proj"
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // Lookup "hello.txt" under "proj"
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, proj_ino, b"hello.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let file_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // Open and read "hello.txt"
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 3, file_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        let mut read_in = Vec::new();
        read_in.extend_from_slice(&fh.to_le_bytes());
        read_in.extend_from_slice(&0u64.to_le_bytes());
        read_in.extend_from_slice(&64u32.to_le_bytes());
        read_in.extend_from_slice(&[0u8; 20]);
        let rep = fs.handle_fuse(&make_hdr(FUSE_READ, 4, file_ino, &read_in)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(&rep[16..], b"from-mac");

        // Writing inside synthetic root must be rejected with -EROFS
        let rep = fs.handle_fuse(&make_hdr(FUSE_UNLINK, 5, ROOT_INODE, b"proj\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EROFS);

        // Hard link shares the same FUSE nodeid (#1073 Scenario 7)
        std::fs::hard_link(dir.join("hello.txt"), dir.join("hello-hl.txt")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 6, proj_ino, b"hello-hl.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let hl_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        assert_eq!(hl_ino, file_ino);

        // Atomic safe-write rename replaces the file with a new host inode -> new FUSE nodeid (#1073)
        std::fs::write(dir.join(".hello.tmp"), b"replaced").unwrap();
        std::fs::rename(dir.join(".hello.tmp"), dir.join("hello.txt")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 7, proj_ino, b"hello.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let new_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        assert_ne!(new_ino, file_ino);

        // Host directory rename (`mv a b`) rewrites cached descendant paths (#1044)
        std::fs::create_dir_all(dir.join("a/sub")).unwrap();
        std::fs::write(dir.join("a/sub/g"), b"deep").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 8, proj_ino, b"a\0")).unwrap();
        let a_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 9, a_ino, b"sub\0")).unwrap();
        let sub_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::rename(dir.join("a"), dir.join("b")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 10, proj_ino, b"b\0")).unwrap();
        assert_eq!(u64::from_le_bytes(rep[16..24].try_into().unwrap()), a_ino);
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 11, sub_ino, b"g\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // OPENDIR snapshots lazily at READDIR(offset=0), so concurrent creates
        // after OPENDIR are visible when listing starts.
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 12, proj_ino, &[0u8; 8])).unwrap();
        let dfh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::write(dir.join("after-opendir.txt"), b"x").unwrap();
        let mut rd_in = Vec::new();
        rd_in.extend_from_slice(&dfh.to_le_bytes());
        rd_in.extend_from_slice(&0u64.to_le_bytes());
        rd_in.extend_from_slice(&4096u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READDIR, 13, proj_ino, &rd_in)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert!(rep[16..].windows(b"after-opendir.txt".len()).any(|w| w == b"after-opendir.txt"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_fs_xattrs_rename2_and_dead_node_safety() {
        assert_eq!(macos_to_linux_errno(libc::ENOTSUP), LINUX_EOPNOTSUPP);
        assert_eq!(macos_to_linux_errno(libc::ERANGE), LINUX_ERANGE);

        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-xattr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"alpha").unwrap();
        std::fs::write(dir.join("b.txt"), b"beta").unwrap();
        std::os::unix::fs::symlink("a.txt", dir.join("lnk")).unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        });
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, proj_ino, b"a.txt\0")).unwrap();
        let a_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 3, proj_ino, b"b.txt\0")).unwrap();
        let b_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 4, proj_ino, b"lnk\0")).unwrap();
        let lnk_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // 1. SETXATTR with XATTR_CREATE succeeds once, fails EEXIST second time;
        //    XATTR_REPLACE updates existing value and fails ENODATA on missing attr.
        let make_setx = |name: &[u8], val: &[u8], flags: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&(val.len() as u32).to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(name);
            b.push(0);
            b.extend_from_slice(val);
            b
        };
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 10, a_ino, &make_setx(b"trusted.kiri.owner", b"1000:1000", LINUX_XATTR_CREATE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 11, a_ino, &make_setx(b"trusted.kiri.owner", b"2000:2000", LINUX_XATTR_CREATE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EEXIST);
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 12, a_ino, &make_setx(b"trusted.kiri.owner", b"1001:1001", LINUX_XATTR_REPLACE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 13, a_ino, &make_setx(b"user.missing", b"x", LINUX_XATTR_REPLACE))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENODATA);

        // Symlink XATTR_NOFOLLOW stores on symlink itself, leaving a.txt unchanged.
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 14, lnk_ino, &make_setx(b"trusted.kiri.owner", b"1005:1005", 0))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // 2. GETXATTR size-0 query, ERANGE on tiny buffer, exact read.
        let make_getx = |name: &[u8], size: u32| {
            let mut b = Vec::new();
            b.extend_from_slice(&size.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(name);
            b.push(0);
            b
        };
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 15, a_ino, &make_getx(b"trusted.kiri.owner", 0))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rep[16..20].try_into().unwrap()), 9);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 16, a_ino, &make_getx(b"trusted.kiri.owner", 4))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ERANGE);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 17, a_ino, &make_getx(b"trusted.kiri.owner", 9))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(&rep[16..], b"1001:1001");
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 18, lnk_ino, &make_getx(b"trusted.kiri.owner", 16))).unwrap();
        assert_eq!(&rep[16..], b"1005:1005");

        // 3. LISTXATTR size-0 + exact read + ERANGE, then REMOVEXATTR.
        let rep = fs.handle_fuse(&make_hdr(FUSE_LISTXATTR, 19, a_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let list_sz = u32::from_le_bytes(rep[16..20].try_into().unwrap());
        assert!(list_sz >= b"trusted.kiri.owner\0".len() as u32);
        let mut lsmall = [0u8; 8];
        lsmall[0..4].copy_from_slice(&4u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LISTXATTR, 20, a_ino, &lsmall)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ERANGE);
        let mut lexact = [0u8; 8];
        lexact[0..4].copy_from_slice(&list_sz.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LISTXATTR, 21, a_ino, &lexact)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert!(rep[16..].windows(b"trusted.kiri.owner\0".len()).any(|w| w == b"trusted.kiri.owner\0"));

        let rep = fs.handle_fuse(&make_hdr(FUSE_REMOVEXATTR, 22, a_ino, b"trusted.kiri.owner\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 23, a_ino, &make_getx(b"trusted.kiri.owner", 0))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENODATA);

        // 4. RENAME2 RENAME_NOREPLACE must NOT overwrite existing target.
        let make_rename2 = |newdir: u64, flags: u32, oldn: &[u8], newn: &[u8]| {
            let mut b = Vec::new();
            b.extend_from_slice(&newdir.to_le_bytes());
            b.extend_from_slice(&flags.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(oldn);
            b.push(0);
            b.extend_from_slice(newn);
            b.push(0);
            b
        };
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 24, proj_ino, &make_rename2(proj_ino, LINUX_RENAME_NOREPLACE, b"a.txt", b"b.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EEXIST);
        assert_eq!(std::fs::read(dir.join("b.txt")).unwrap(), b"beta");

        // 5. RENAME2 RENAME_EXCHANGE atomically swaps contents and updates cached paths.
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 25, proj_ino, &make_rename2(proj_ino, LINUX_RENAME_EXCHANGE, b"a.txt", b"b.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(std::fs::read(dir.join("a.txt")).unwrap(), b"beta");
        assert_eq!(std::fs::read(dir.join("b.txt")).unwrap(), b"alpha");

        // 6. Overwriting rename marks overwritten target inode dead so GETATTR returns -ENOENT.
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 26, proj_ino, &make_rename2(proj_ino, 0, b"a.txt", b"b.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 27, a_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 28, b_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // 7. Unsupported RENAME2 flag returns -EINVAL (never -ENOSYS, which would disable rename2).
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 29, proj_ino, &make_rename2(proj_ino, 0x80, b"b.txt", b"c.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EINVAL);

        // 8. Renaming between two hard links to the same inode is a no-op and keeps the inode live.
        std::fs::hard_link(dir.join("b.txt"), dir.join("b_hl.txt")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 30, proj_ino, &make_rename2(proj_ino, 0, b"b.txt", b"b_hl.txt"))).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 31, b_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::remove_file(dir.join("b_hl.txt")).unwrap();

        // 9. UNLINK marks the unlinked file's node dead so a new file at the same path cannot alias it.
        let rep = fs.handle_fuse(&make_hdr(FUSE_UNLINK, 32, proj_ino, b"b.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::write(dir.join("b.txt"), b"recreated").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 33, b_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);

        // 10. RMDIR marks the removed directory's node dead.
        std::fs::create_dir(dir.join("sub")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 34, proj_ino, b"sub\0")).unwrap();
        let sub_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_RMDIR, 35, proj_ino, b"sub\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::create_dir(dir.join("sub")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 36, sub_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_fs_blocks_hardlink_symlink_escape_and_fifo_hang() {
        let base = std::env::temp_dir().join(format!("kiri-hvf-fs-escape-{}", std::process::id()));
        let share_dir = base.join("share");
        let secret_file = base.join("host-secret.txt");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&share_dir).unwrap();
        std::fs::write(&secret_file, b"TOP-SECRET-HOST-KEY").unwrap();
        std::fs::write(share_dir.join("a"), b"original-data").unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: share_dir.clone() }],
        });

        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, proj_ino, b"a\0")).unwrap();
        let a_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // LINK a -> h, UNLINK h, SYMLINK h -> host secret outside share.
        let mut link_body = a_ino.to_le_bytes().to_vec();
        link_body.extend_from_slice(b"h\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_LINK, 3, proj_ino, &link_body)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        let rep = fs.handle_fuse(&make_hdr(FUSE_UNLINK, 4, proj_ino, b"h\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        let mut sym_body = b"h\0".to_vec();
        sym_body.extend_from_slice(secret_file.as_os_str().as_bytes());
        sym_body.push(0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_SYMLINK, 5, proj_ino, &sym_body)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // OPEN + READ on node `a` must read `a` ("original-data") or fail, NEVER read the host secret!
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 6, a_ino, &[0u8; 8])).unwrap();
        let err = i32::from_le_bytes(rep[4..8].try_into().unwrap());
        if err == 0 {
            let fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
            let mut read_in = Vec::new();
            read_in.extend_from_slice(&fh.to_le_bytes());
            read_in.extend_from_slice(&0u64.to_le_bytes());
            read_in.extend_from_slice(&64u32.to_le_bytes());
            read_in.extend_from_slice(&[0u8; 20]);
            let rrep = fs.handle_fuse(&make_hdr(FUSE_READ, 7, a_ino, &read_in)).unwrap();
            assert_eq!(i32::from_le_bytes(rrep[4..8].try_into().unwrap()), 0);
            assert_eq!(&rrep[16..], b"original-data", "node `a` must not follow replaced symlink `h`");
            let _ = fs.handle_fuse(&make_hdr(FUSE_RELEASE, 8, a_ino, &fh.to_le_bytes()));
        }

        // SETATTR size=0 on node `a` must NEVER truncate the outside secret file!
        let mut setattr_body = vec![0u8; 88];
        setattr_body[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes());
        let _ = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 9, a_ino, &setattr_body));
        assert_eq!(
            std::fs::read(&secret_file).unwrap(),
            b"TOP-SECRET-HOST-KEY",
            "SETATTR on node `a` must never touch outside symlink target"
        );

        // Direct path swap on host: replace a file with a symlink to outside secret while cached.
        std::fs::write(share_dir.join("victim"), b"safe").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 10, proj_ino, b"victim\0")).unwrap();
        let victim_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::remove_file(share_dir.join("victim")).unwrap();
        std::os::unix::fs::symlink(&secret_file, share_dir.join("victim")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 11, victim_ino, &[0u8; 8])).unwrap();
        assert_ne!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "OPEN must refuse symlink replacement at cached path"
        );
        let _ = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 12, victim_ino, &setattr_body));
        assert_eq!(
            std::fs::read(&secret_file).unwrap(),
            b"TOP-SECRET-HOST-KEY",
            "SETATTR must refuse symlink replacement at cached path"
        );

        // FIFO swap on host: OPEN on cached path replaced with a FIFO must NOT block!
        std::fs::write(share_dir.join("pipe_victim"), b"safe").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 13, proj_ino, b"pipe_victim\0")).unwrap();
        let pv_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::remove_file(share_dir.join("pipe_victim")).unwrap();
        let fifo_cs = cstr_path(&share_dir.join("pipe_victim")).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_cs.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let share_dir_clone = share_dir.clone();
        std::thread::spawn(move || {
            let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 14, pv_ino, &[0u8; 8])).unwrap();
            let _ = tx.send(i32::from_le_bytes(rep[4..8].try_into().unwrap()));
            drop(share_dir_clone);
        });
        let err = rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .expect("OPEN on host-swapped FIFO blocked the host thread");
        assert_ne!(err, 0, "OPEN on host-swapped FIFO must return an error");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn virtio_fs_lseek_translates_linux_seek_data_and_seek_hole() {
        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-lseek-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Create a sparse file: 1 MiB of real data followed by a 1 MiB hole.
        {
            use std::io::Write;
            let mut f = std::fs::File::create(dir.join("sparse.bin")).unwrap();
            f.write_all(&vec![0x5Au8; 1024 * 1024]).unwrap();
            f.set_len(2 * 1024 * 1024).unwrap();
        }

        let mut fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        });
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, proj_ino, b"sparse.bin\0")).unwrap();
        let file_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 3, file_ino, &[0u8; 8])).unwrap();
        let fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        let lseek = |fs: &mut VirtioFs, offset: i64, linux_whence: u32| {
            let mut body = Vec::new();
            body.extend_from_slice(&fh.to_le_bytes());
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&linux_whence.to_le_bytes());
            body.extend_from_slice(&0u32.to_le_bytes());
            let rep = fs.handle_fuse(&make_hdr(FUSE_LSEEK, 4, file_ino, &body)).unwrap();
            let err = i32::from_le_bytes(rep[4..8].try_into().unwrap());
            if err != 0 {
                Err(err)
            } else {
                Ok(u64::from_le_bytes(rep[16..24].try_into().unwrap()))
            }
        };

        // Linux SEEK_DATA = 3 -> data starts at offset 0.
        assert_eq!(lseek(&mut fs, 0, 3), Ok(0), "Linux SEEK_DATA(0) must return 0, not first hole");
        // Linux SEEK_HOLE = 4 -> first hole starts at >= 1 MiB.
        let hole_off = lseek(&mut fs, 0, 4).expect("Linux SEEK_HOLE(0) must succeed");
        assert!(
            hole_off >= 1024 * 1024,
            "Linux SEEK_HOLE(0) must return >= 1 MiB, got {hole_off}"
        );
        // Unknown whence must return -EINVAL.
        assert_eq!(lseek(&mut fs, 0, 99), Err(-LINUX_EINVAL));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_fs_open_unlinked_file_supports_getattr_setattr_and_io() {
        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-unlink-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        });
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // CREATE "tmp.dat" (O_RDWR)
        let mut create_body = Vec::new();
        create_body.extend_from_slice(&2u32.to_le_bytes()); // O_RDWR
        create_body.extend_from_slice(&0o644u32.to_le_bytes());
        create_body.extend_from_slice(&0u32.to_le_bytes());
        create_body.extend_from_slice(&0u32.to_le_bytes());
        create_body.extend_from_slice(b"tmp.dat\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_CREATE, 2, proj_ino, &create_body)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let file_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let fh = u64::from_le_bytes(rep[16 + 128..16 + 136].try_into().unwrap());

        // WRITE "hello world"
        let mut wbody = Vec::new();
        wbody.extend_from_slice(&fh.to_le_bytes());
        wbody.extend_from_slice(&0u64.to_le_bytes());
        wbody.extend_from_slice(&11u32.to_le_bytes());
        wbody.extend_from_slice(&[0u8; 20]);
        wbody.extend_from_slice(b"hello world");
        let rep = fs.handle_fuse(&make_hdr(FUSE_WRITE, 3, file_ino, &wbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // UNLINK "tmp.dat" while still open.
        let rep = fs.handle_fuse(&make_hdr(FUSE_UNLINK, 4, proj_ino, b"tmp.dat\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);

        // GETATTR without FUSE_GETATTR_FH must still succeed while an open handle exists.
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 5, file_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "GETATTR without fh on open unlinked file");
        let sz = u64::from_le_bytes(rep[16 + 24..16 + 32].try_into().unwrap());
        assert_eq!(sz, 11);

        // SETATTR with FATTR_SIZE | FATTR_MODE | FATTR_FH (bit 6) must succeed on open unlinked file.
        const TEST_FATTR_FH: u32 = 1 << 6;
        let mut sbody = vec![0u8; 88];
        sbody[0..4].copy_from_slice(&(FATTR_SIZE | FATTR_MODE | TEST_FATTR_FH).to_le_bytes());
        sbody[8..16].copy_from_slice(&fh.to_le_bytes());
        sbody[16..24].copy_from_slice(&5u64.to_le_bytes());
        sbody[68..72].copy_from_slice(&0o600u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 6, file_ino, &sbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "SETATTR on open unlinked file");
        let new_sz = u64::from_le_bytes(rep[16 + 24..16 + 32].try_into().unwrap());
        assert_eq!(new_sz, 5);

        // READ returns truncated "hello".
        let mut rbody = Vec::new();
        rbody.extend_from_slice(&fh.to_le_bytes());
        rbody.extend_from_slice(&0u64.to_le_bytes());
        rbody.extend_from_slice(&64u32.to_le_bytes());
        rbody.extend_from_slice(&[0u8; 20]);
        let rep = fs.handle_fuse(&make_hdr(FUSE_READ, 7, file_ino, &rbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(&rep[16..], b"hello");

        // RELEASE closes the last handle; GETATTR must now return -ENOENT.
        let rep = fs.handle_fuse(&make_hdr(FUSE_RELEASE, 8, file_ino, &fh.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 9, file_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_fs_fsync_errors_o_append_umask_mknod_fallocate_and_stable_ino() {
        // Extended macOS -> Linux errno table
        assert_eq!(macos_to_linux_errno(libc::EDEADLK), 35);
        assert_eq!(macos_to_linux_errno(libc::ENOLCK), 37);
        assert_eq!(macos_to_linux_errno(libc::EOVERFLOW), 75);
        assert_eq!(macos_to_linux_errno(libc::EILSEQ), 84);
        assert_eq!(macos_to_linux_errno(libc::ESTALE), 116);

        let dir = std::env::temp_dir().join(format!("kiri-hvf-fs-misc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        });
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"proj\0")).unwrap();
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // 1. FUSE_FSYNC on a non-fsyncable fd (pipe) must return an error, not 0.
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let pipe_r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let _pipe_w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let bad_fh = 9999u64;
        fs.state().open_files.insert(
            bad_fh,
            OpenFile { fd: Arc::new(pipe_r), nodeid: proj_ino, writable: false, append: false },
        );
        let rep = fs.handle_fuse(&make_hdr(FUSE_FSYNC, 2, proj_ino, &bad_fh.to_le_bytes())).unwrap();
        assert_ne!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "FUSE_FSYNC must propagate fsync() failure"
        );
        fs.state().open_files.remove(&bad_fh);
        // FUSE_FSYNC on unknown fh must return -EBADF.
        let rep = fs.handle_fuse(&make_hdr(FUSE_FSYNC, 3, proj_ino, &bad_fh.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EBADF);
        // FUSE_FSYNCDIR on unknown fh must return -EBADF.
        let rep = fs.handle_fuse(&make_hdr(FUSE_FSYNCDIR, 300, proj_ino, &bad_fh.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EBADF);

        // 2a. O_APPEND + FUSE_WRITE (direct append, no FUSE_WRITE_CACHE) must
        //     append atomically past concurrent host writes even when the guest
        //     passes a stale offset.
        std::fs::write(dir.join("app.txt"), b"0123456789").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 4, proj_ino, b"app.txt\0")).unwrap();
        let app_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let open_flags = (2u32 | LINUX_O_APPEND).to_le_bytes();
        let mut obody = [0u8; 8];
        obody[0..4].copy_from_slice(&open_flags);
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 5, app_ino, &obody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let afh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        // Host concurrently appends before guest's O_APPEND write arrives with stale offset 10.
        {
            use std::io::Write;
            let mut hf = std::fs::OpenOptions::new().append(true).open(dir.join("app.txt")).unwrap();
            hf.write_all(b"-HOST").unwrap();
        }
        let mut wbody = Vec::new();
        wbody.extend_from_slice(&afh.to_le_bytes());
        wbody.extend_from_slice(&10u64.to_le_bytes()); // stale guest i_size
        wbody.extend_from_slice(&6u32.to_le_bytes());
        wbody.extend_from_slice(&0u32.to_le_bytes()); // write_flags = 0 (direct append)
        wbody.extend_from_slice(&0u64.to_le_bytes()); // lock_owner
        wbody.extend_from_slice(&LINUX_O_APPEND.to_le_bytes()); // flags
        wbody.extend_from_slice(&0u32.to_le_bytes()); // padding
        wbody.extend_from_slice(b"-GUEST");
        let rep = fs.handle_fuse(&make_hdr(FUSE_WRITE, 6, app_ino, &wbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(std::fs::read(dir.join("app.txt")).unwrap(), b"0123456789-HOST-GUEST");

        // 2b. Clearing O_APPEND via fcntl(F_SETFL) (req_flags = 0, write_flags = 0)
        //     must write at explicit offset 0 via pwrite(2) instead of appending.
        let mut wcleared = Vec::new();
        wcleared.extend_from_slice(&afh.to_le_bytes());
        wcleared.extend_from_slice(&0u64.to_le_bytes()); // explicit offset 0
        wcleared.extend_from_slice(&3u32.to_le_bytes());
        wcleared.extend_from_slice(&0u32.to_le_bytes()); // write_flags = 0
        wcleared.extend_from_slice(&0u64.to_le_bytes()); // lock_owner
        wcleared.extend_from_slice(&0u32.to_le_bytes()); // req_flags = 0 (O_APPEND cleared!)
        wcleared.extend_from_slice(&0u32.to_le_bytes());
        wcleared.extend_from_slice(b"XYZ");
        let rep = fs.handle_fuse(&make_hdr(FUSE_WRITE, 59, app_ino, &wcleared)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(std::fs::read(dir.join("app.txt")).unwrap(), b"XYZ3456789-HOST-GUEST");

        // 2c. Page-cache writeback (FUSE_WRITE_CACHE) on an O_APPEND fd still
        //     honors explicit offset 0 via Darwin pwrite(2).
        let mut wcache = Vec::new();
        wcache.extend_from_slice(&afh.to_le_bytes());
        wcache.extend_from_slice(&0u64.to_le_bytes()); // explicit offset 0
        wcache.extend_from_slice(&3u32.to_le_bytes());
        wcache.extend_from_slice(&FUSE_WRITE_CACHE.to_le_bytes());
        wcache.extend_from_slice(&[0u8; 16]);
        wcache.extend_from_slice(b"ABC");
        let rep = fs.handle_fuse(&make_hdr(FUSE_WRITE, 60, app_ino, &wcache)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(std::fs::read(dir.join("app.txt")).unwrap(), b"ABC3456789-HOST-GUEST");

        // 3. FUSE_CREATE with mode=0o777, umask=0 must not be stripped by host daemon umask.
        let mut cbody = Vec::new();
        cbody.extend_from_slice(&2u32.to_le_bytes());
        cbody.extend_from_slice(&0o777u32.to_le_bytes());
        cbody.extend_from_slice(&0u32.to_le_bytes()); // umask=0
        cbody.extend_from_slice(&0u32.to_le_bytes());
        cbody.extend_from_slice(b"world.sh\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_CREATE, 7, proj_ino, &cbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let st = lstat_path(&dir.join("world.sh")).unwrap();
        assert_eq!(st.st_mode & 0o777, 0o777, "host umask must not double-mask guest CREATE mode");

        // 4. FUSE_MKNOD must reject S_IFSOCK instead of silently creating a regular file.
        let mut mbody = Vec::new();
        mbody.extend_from_slice(&(u32::from(libc::S_IFSOCK) | 0o666).to_le_bytes());
        mbody.extend_from_slice(&0u32.to_le_bytes());
        mbody.extend_from_slice(&0u32.to_le_bytes());
        mbody.extend_from_slice(&0u32.to_le_bytes());
        mbody.extend_from_slice(b"bad.sock\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_MKNOD, 8, proj_ino, &mbody)).unwrap();
        assert_ne!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "FUSE_MKNOD(S_IFSOCK) must be rejected"
        );
        assert!(!dir.join("bad.sock").exists());

        // 5. FUSE_FALLOCATE must reject offset + length overflow instead of truncating.
        let mut fbody = Vec::new();
        fbody.extend_from_slice(&afh.to_le_bytes());
        fbody.extend_from_slice(&(u64::MAX - 16).to_le_bytes());
        fbody.extend_from_slice(&64u64.to_le_bytes());
        fbody.extend_from_slice(&0u32.to_le_bytes());
        fbody.extend_from_slice(&0u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_FALLOCATE, 9, app_ino, &fbody)).unwrap();
        assert_ne!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "FUSE_FALLOCATE overflow must fail"
        );

        // 6. Stable attr.ino across FORGET + re-LOOKUP (so git index does not go stale).
        let rep1 = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 10, proj_ino, b"app.txt\0")).unwrap();
        let node1 = u64::from_le_bytes(rep1[16..24].try_into().unwrap());
        let attr_ino1 = u64::from_le_bytes(rep1[16 + 40..16 + 48].try_into().unwrap());
        // Forget all lookup refs (initial lookup + this lookup = 2).
        let _ = fs.handle_fuse(&make_hdr(FUSE_FORGET, 11, node1, &2u64.to_le_bytes()));
        let rep2 = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 12, proj_ino, b"app.txt\0")).unwrap();
        let attr_ino2 = u64::from_le_bytes(rep2[16 + 40..16 + 48].try_into().unwrap());
        assert_eq!(attr_ino1, attr_ino2, "attr.ino must remain stable across FORGET and re-LOOKUP");

        // 7. Open-file FD cap returns -EMFILE without exhausting daemon descriptors.
        let capped = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }],
        })
        .with_max_open_files(2);
        let rep = capped.handle_fuse(&make_hdr(FUSE_LOOKUP, 20, ROOT_INODE, b"proj\0")).unwrap();
        let cproj = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = capped.handle_fuse(&make_hdr(FUSE_LOOKUP, 21, cproj, b"app.txt\0")).unwrap();
        let capp = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let r1 = capped.handle_fuse(&make_hdr(FUSE_OPEN, 22, capp, &[0u8; 8])).unwrap();
        let r2 = capped.handle_fuse(&make_hdr(FUSE_OPEN, 23, capp, &[0u8; 8])).unwrap();
        let r3 = capped.handle_fuse(&make_hdr(FUSE_OPEN, 24, capp, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(r1[4..8].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(r2[4..8].try_into().unwrap()), 0);
        assert_eq!(i32::from_le_bytes(r3[4..8].try_into().unwrap()), -LINUX_EMFILE);

        // 8. chmod 000 -> chmod 644 via FUSE_SETATTR works even when file is unreadable.
        std::fs::write(dir.join("locked.txt"), b"x").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 30, proj_ino, b"locked.txt\0")).unwrap();
        let locked_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut s0 = vec![0u8; 88];
        s0[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        s0[68..72].copy_from_slice(&0o000u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 31, locked_ino, &s0)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let mut s644 = vec![0u8; 88];
        s644[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        s644[68..72].copy_from_slice(&0o644u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 32, locked_ino, &s644)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(lstat_path(&dir.join("locked.txt")).unwrap().st_mode & 0o777, 0o644);

        // 9. FUSE_SETATTR without FATTR_FH ignores fh and never truncates another open file.
        std::fs::write(dir.join("other.txt"), b"0123456789").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 33, proj_ino, b"other.txt\0")).unwrap();
        let other_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut no_fh_trunc = vec![0u8; 88];
        no_fh_trunc[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes()); // FATTR_FH NOT set
        no_fh_trunc[8..16].copy_from_slice(&afh.to_le_bytes()); // points to app.txt!
        no_fh_trunc[16..24].copy_from_slice(&2u64.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 34, other_ino, &no_fh_trunc)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(std::fs::read(dir.join("other.txt")).unwrap(), b"01");
        assert_eq!(std::fs::read(dir.join("app.txt")).unwrap(), b"ABC3456789-HOST-GUEST");

        // 10. RENAME overwriting a hard link keeps the surviving hard link's inode live.
        std::fs::write(dir.join("keep.txt"), b"keep").unwrap();
        std::fs::hard_link(dir.join("keep.txt"), dir.join("keep_hl.txt")).unwrap();
        std::fs::write(dir.join("replacer.txt"), b"new").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 35, proj_ino, b"keep.txt\0")).unwrap();
        let keep_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let _ = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 36, proj_ino, b"keep_hl.txt\0")).unwrap();
        let mut rbody = Vec::new();
        rbody.extend_from_slice(&proj_ino.to_le_bytes());
        rbody.extend_from_slice(b"replacer.txt\0keep_hl.txt\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME, 37, proj_ino, &rbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 38, keep_ino, &[0u8; 16])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "surviving hard link must remain live");

        // 11. FUSE_FALLOCATE with FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE keeps size and zeroes range.
        std::fs::write(dir.join("punch.bin"), vec![0xAAu8; 65536]).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 39, proj_ino, b"punch.bin\0")).unwrap();
        let punch_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 40, punch_ino, &2u32.to_le_bytes())).unwrap();
        let pfh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut pbody = Vec::new();
        pbody.extend_from_slice(&pfh.to_le_bytes());
        pbody.extend_from_slice(&0u64.to_le_bytes());
        pbody.extend_from_slice(&16384u64.to_le_bytes());
        pbody.extend_from_slice(&(LINUX_FALLOC_FL_PUNCH_HOLE | LINUX_FALLOC_FL_KEEP_SIZE).to_le_bytes());
        pbody.extend_from_slice(&0u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_FALLOCATE, 41, punch_ino, &pbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let punched = std::fs::read(dir.join("punch.bin")).unwrap();
        assert_eq!(punched.len(), 65536);
        assert!(punched[..16384].iter().all(|&b| b == 0));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtio_fs_access_nofollow_trunc_guard_dir_overwrite_xattr_000_socket_and_cross_root() {
        let base = std::env::temp_dir().join(format!("kiri-hvf-fs-audit-v2-{}", std::process::id()));
        let root1 = base.join("root1");
        let root2 = base.join("root2");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&root1).unwrap();
        std::fs::create_dir_all(&root2).unwrap();

        let mut fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![
                ShareDir { name: "r1".to_owned(), dir: root1.clone() },
                ShareDir { name: "r2".to_owned(), dir: root2.clone() },
            ],
        });
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"r1\0")).unwrap();
        let r1_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, ROOT_INODE, b"r2\0")).unwrap();
        let r2_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // 1. FUSE_ACCESS on a dangling symlink must NOT follow it (AT_SYMLINK_NOFOLLOW):
        //    probing /nonexistent_kiri_probe must inspect the symlink itself (0), not return -ENOENT.
        let mut sym = b"probe_lnk\0/nonexistent_kiri_outside_path_xyz\0".to_vec();
        let rep = fs.handle_fuse(&make_hdr(FUSE_SYMLINK, 3, r1_ino, &sym)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let probe_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_ACCESS, 4, probe_ino, &0u32.to_le_bytes())).unwrap();
        assert_eq!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "FUSE_ACCESS must use AT_SYMLINK_NOFOLLOW and not follow symlinks out of share"
        );
        // FUSE_STATFS on a dangling symlink must also use confined fstatvfs and never follow it.
        let rep = fs.handle_fuse(&make_hdr(FUSE_STATFS, 400, probe_ino, &[])).unwrap();
        assert_eq!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "FUSE_STATFS on a dangling symlink must not follow the symlink"
        );
        sym.clear();

        // 2. FUSE_OPEN with O_TRUNC on a host-replaced file must NOT truncate the new file!
        std::fs::write(root1.join("rep.txt"), b"old").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 5, r1_ino, b"rep.txt\0")).unwrap();
        let old_rep_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::remove_file(root1.join("rep.txt")).unwrap();
        std::fs::write(root1.join("rep.txt"), b"DO-NOT-TRUNCATE").unwrap();
        let mut trunc_open = [0u8; 8];
        trunc_open[0..4].copy_from_slice(&(1u32 | LINUX_O_TRUNC).to_le_bytes()); // O_WRONLY | O_TRUNC
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 6, old_rep_ino, &trunc_open)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);
        assert_eq!(
            std::fs::read(root1.join("rep.txt")).unwrap(),
            b"DO-NOT-TRUNCATE",
            "O_TRUNC must not truncate a host-replaced file before host_key verification"
        );

        // 3. FUSE_RENAME overwriting an empty directory (st_nlink >= 2) must mark target dead.
        std::fs::create_dir(root1.join("dir_a")).unwrap();
        std::fs::create_dir(root1.join("dir_b")).unwrap();
        let _ = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 7, r1_ino, b"dir_a\0")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 8, r1_ino, b"dir_b\0")).unwrap();
        let dir_b_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut rbody = r1_ino.to_le_bytes().to_vec();
        rbody.extend_from_slice(b"dir_a\0dir_b\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME, 9, r1_ino, &rbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 10, dir_b_ino, &[0u8; 16])).unwrap();
        assert_eq!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            -LINUX_ENOENT,
            "overwritten empty directory inode must be marked dead"
        );

        // 4. Xattrs work on a write-only (chmod 0200) file where open(O_RDONLY) fails with EACCES.
        std::fs::write(root1.join("z.txt"), b"x").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 11, r1_ino, b"z.txt\0")).unwrap();
        let z_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut s_mode = vec![0u8; 88];
        s_mode[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        s_mode[68..72].copy_from_slice(&0o200u32.to_le_bytes());
        assert_eq!(i32::from_le_bytes(fs.handle_fuse(&make_hdr(FUSE_SETATTR, 12, z_ino, &s_mode)).unwrap()[4..8].try_into().unwrap()), 0);
        let mut sx = Vec::new();
        sx.extend_from_slice(&3u32.to_le_bytes());
        sx.extend_from_slice(&0u32.to_le_bytes());
        sx.extend_from_slice(b"user.zero\0val");
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETXATTR, 13, z_ino, &sx)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "SETXATTR on write-only 0200 file");
        // Restore readable mode and verify the xattr was stored.
        s_mode[68..72].copy_from_slice(&0o644u32.to_le_bytes());
        assert_eq!(i32::from_le_bytes(fs.handle_fuse(&make_hdr(FUSE_SETATTR, 14, z_ino, &s_mode)).unwrap()[4..8].try_into().unwrap()), 0);
        let mut gx = Vec::new();
        gx.extend_from_slice(&16u32.to_le_bytes());
        gx.extend_from_slice(&0u32.to_le_bytes());
        gx.extend_from_slice(b"user.zero\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 15, z_ino, &gx)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "GETXATTR after 0200 SETXATTR");
        assert_eq!(&rep[16..], b"val");

        // 5. SETATTR works on a Unix domain socket created on the host.
        let sock_path = root1.join("s.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 16, r1_ino, b"s.sock\0")).unwrap();
        let sock_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut smode = vec![0u8; 88];
        smode[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        smode[68..72].copy_from_slice(&0o660u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 17, sock_ino, &smode)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "SETATTR chmod on Unix socket");

        // 6. Host rename of symlink + recreation of old name: READLINK reads the moved symlink, not new decoy.
        std::os::unix::fs::symlink("real-target", root1.join("cur.tmp")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 18, r1_ino, b"cur.tmp\0")).unwrap();
        let lnk_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::rename(root1.join("cur.tmp"), root1.join("cur")).unwrap();
        std::os::unix::fs::symlink("wrong-decoy", root1.join("cur.tmp")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 19, r1_ino, b"cur\0")).unwrap();
        assert_eq!(u64::from_le_bytes(rep[16..24].try_into().unwrap()), lnk_ino);
        let rep = fs.handle_fuse(&make_hdr(FUSE_READLINK, 20, lnk_ino, &[])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(&rep[16..], b"real-target", "READLINK must follow verified live alias, not replaced old name");

        // 7. Cross-root hard link + rename keeps both roots' aliases intact.
        std::fs::write(root1.join("x.txt"), b"shared-x").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 21, r1_ino, b"x.txt\0")).unwrap();
        let x_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut lbody = x_ino.to_le_bytes().to_vec();
        lbody.extend_from_slice(b"x_in_r2.txt\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_LINK, 22, r2_ino, &lbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        // Unlink root1 alias; node must remain accessible through root2 alias.
        let rep = fs.handle_fuse(&make_hdr(FUSE_UNLINK, 23, r1_ino, b"x.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 24, x_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "cross-root hard link must remain openable");

        // 8. Search-only (0o311) directory still allows child LOOKUP and OPEN.
        std::fs::create_dir(root1.join("search_only")).unwrap();
        std::fs::write(root1.join("search_only/inside.txt"), b"ok").unwrap();
        unsafe {
            let cs = cstr_path(&root1.join("search_only")).unwrap();
            assert_eq!(libc::chmod(cs.as_ptr(), 0o311), 0);
        }
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 25, r1_ino, b"search_only\0")).unwrap();
        let so_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 26, so_ino, b"inside.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "LOOKUP inside 0311 search-only dir");
        unsafe {
            let cs = cstr_path(&root1.join("search_only")).unwrap();
            let _ = libc::chmod(cs.as_ptr(), 0o755);
        }

        // 9. Unaligned FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE zeroes partial range cleanly.
        std::fs::write(root1.join("unaligned.bin"), vec![0xBBu8; 8192]).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 27, r1_ino, b"unaligned.bin\0")).unwrap();
        let ua_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 28, ua_ino, &2u32.to_le_bytes())).unwrap();
        let ufh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut ubody = Vec::new();
        ubody.extend_from_slice(&ufh.to_le_bytes());
        ubody.extend_from_slice(&100u64.to_le_bytes());
        ubody.extend_from_slice(&500u64.to_le_bytes());
        ubody.extend_from_slice(&(LINUX_FALLOC_FL_PUNCH_HOLE | LINUX_FALLOC_FL_KEEP_SIZE).to_le_bytes());
        ubody.extend_from_slice(&0u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_FALLOCATE, 29, ua_ino, &ubody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "unaligned punch hole");
        let data = std::fs::read(root1.join("unaligned.bin")).unwrap();
        assert_eq!(data.len(), 8192);
        assert!(data[..100].iter().all(|&b| b == 0xBB));
        assert!(data[100..600].iter().all(|&b| b == 0));
        assert!(data[600..].iter().all(|&b| b == 0xBB));

        // 10. Listing a share root twice via OPENDIR+READDIR must return entries BOTH times
        //     (fresh openat(dfd, ".") offset instead of sharing ShareRoot.dir_fd offset).
        let read_root_names = |fs: &mut VirtioFs, req_id: u64| -> Vec<u8> {
            let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, req_id, r1_ino, &[0u8; 8])).unwrap();
            assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
            let dfh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
            let mut rd = Vec::new();
            rd.extend_from_slice(&dfh.to_le_bytes());
            rd.extend_from_slice(&0u64.to_le_bytes());
            rd.extend_from_slice(&8192u32.to_le_bytes());
            let rep = fs.handle_fuse(&make_hdr(FUSE_READDIR, req_id + 1, r1_ino, &rd)).unwrap();
            assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
            let _ = fs.handle_fuse(&make_hdr(FUSE_RELEASEDIR, req_id + 2, r1_ino, &dfh.to_le_bytes()));
            rep[16..].to_vec()
        };
        let list1 = read_root_names(&mut fs, 30);
        let list2 = read_root_names(&mut fs, 33);
        assert!(
            list1.windows(b"unaligned.bin".len()).any(|w| w == b"unaligned.bin"),
            "first share root listing must contain unaligned.bin"
        );
        assert!(
            list2.windows(b"unaligned.bin".len()).any(|w| w == b"unaligned.bin"),
            "second share root listing must also contain unaligned.bin"
        );

        // 11. Stale alias must NOT mask EOPNOTSUPP/EACCES from the live alias in SETATTR/XATTR fallback.
        let sock2_tmp = root1.join("s2.tmp");
        let sock2_live = root1.join("s2");
        let _listener2 = std::os::unix::net::UnixListener::bind(&sock2_tmp).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 36, r1_ino, b"s2.tmp\0")).unwrap();
        let sock2_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::rename(&sock2_tmp, &sock2_live).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 37, r1_ino, b"s2\0")).unwrap();
        assert_eq!(u64::from_le_bytes(rep[16..24].try_into().unwrap()), sock2_ino);
        let mut sm2 = vec![0u8; 88];
        sm2[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        sm2[68..72].copy_from_slice(&0o660u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 38, sock2_ino, &sm2)).unwrap();
        assert_eq!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "SETATTR on host-renamed Unix socket must not let stale ENOENT hide EOPNOTSUPP fallback"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn fuse_open_with_o_nofollow_succeeds_on_regular_file_and_rejects_symlink() {
        let base = std::env::temp_dir().join(format!("kiri-hvf-fs-nofollow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("share");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("reg.txt"), b"hello-nofollow").unwrap();
        std::os::unix::fs::symlink("reg.txt", root.join("link.txt")).unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".into(),
            dirs: vec![crate::ShareDir { name: "work".into(), dir: root.clone() }],
        });
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"work\0")).unwrap();
        let dir_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // Linux tools such as SQLite, GNU cp -p/-a, and docker cp pass O_NOFOLLOW
        // when opening regular files. Darwin rejects O_NOFOLLOW | O_NOFOLLOW_ANY
        // with EINVAL unless O_NOFOLLOW is stripped when adding O_NOFOLLOW_ANY.
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, dir_ino, b"reg.txt\0")).unwrap();
        let reg_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let open_flags = LINUX_O_NOFOLLOW; // O_RDONLY | O_NOFOLLOW
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 3, reg_ino, &open_flags.to_le_bytes())).unwrap();
        let err = i32::from_le_bytes(rep[4..8].try_into().unwrap());
        assert_eq!(err, 0, "FUSE_OPEN(O_RDONLY | O_NOFOLLOW) on regular file must succeed, got err={err}");
        let fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut rbody = Vec::new();
        rbody.extend_from_slice(&fh.to_le_bytes());
        rbody.extend_from_slice(&0u64.to_le_bytes());
        rbody.extend_from_slice(&64u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READ, 4, reg_ino, &rbody)).unwrap();
        assert_eq!(&rep[16..], b"hello-nofollow");
        let _ = fs.handle_fuse(&make_hdr(FUSE_RELEASE, 5, reg_ino, &fh.to_le_bytes()));

        // O_NOFOLLOW_ANY alone still rejects opening a symlink with ELOOP.
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 6, dir_ino, b"link.txt\0")).unwrap();
        let sym_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 7, sym_ino, &open_flags.to_le_bytes())).unwrap();
        let sym_err = i32::from_le_bytes(rep[4..8].try_into().unwrap());
        assert_eq!(sym_err, -LINUX_ELOOP, "FUSE_OPEN(O_NOFOLLOW) on symlink must return -ELOOP, got {sym_err}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn virtio_fs_batch_forget_cap_open_dirs_cap_reset_and_fifo_precheck() {
        let base = std::env::temp_dir().join(format!("kiri-hvf-fs-phase4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("share");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".into(),
            dirs: vec![crate::ShareDir { name: "work".into(), dir: root.clone() }],
        })
        .with_max_open_dirs(2);

        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"work\0")).unwrap();
        let dir_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, dir_ino, b"a.txt\0")).unwrap();
        let file_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // 1. FUSE_BATCH_FORGET with huge count (u32::MAX) must be bounded by body length.
        let mut bf = Vec::new();
        bf.extend_from_slice(&u32::MAX.to_le_bytes());
        bf.extend_from_slice(&0u32.to_le_bytes());
        let started = std::time::Instant::now();
        assert!(fs.handle_fuse(&make_hdr(FUSE_BATCH_FORGET, 3, ROOT_INODE, &bf)).is_none());
        assert!(started.elapsed() < std::time::Duration::from_millis(50));

        // 2. FUSE_OPENDIR enforces max_open_dirs with -EMFILE.
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 4, dir_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 5, dir_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 6, dir_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EMFILE);

        // 3. FUSE_OPEN and FUSE_CREATE on a FIFO reject with -ENXIO without opening it.
        let fifo_path = root.join("waiter.fifo");
        let fifo_cs = cstr_path(&fifo_path).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_cs.as_ptr(), 0o600) }, 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 7, dir_ino, b"waiter.fifo\0")).unwrap();
        let fifo_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 8, fifo_ino, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENXIO);
        let mut c_fifo = Vec::new();
        c_fifo.extend_from_slice(&2u32.to_le_bytes());
        c_fifo.extend_from_slice(&0o600u32.to_le_bytes());
        c_fifo.extend_from_slice(&0u32.to_le_bytes());
        c_fifo.extend_from_slice(&0u32.to_le_bytes());
        c_fifo.extend_from_slice(b"waiter.fifo\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_CREATE, 80, dir_ino, &c_fifo)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENXIO);

        // 4. Open a file, then reset(): all open files, open dirs and non-root inodes are cleared,
        //    next_fh stays monotonic, stale pre-reset epoch requests return -ESTALE without
        //    repopulating post-reset state, and share root lookup still works cleanly.
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 9, file_ino, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let drained = fs.reset_state(1);
        assert_eq!(drained.len(), 1);
        drop(drained);
        assert!(fs.state().open_files.is_empty());
        assert!(fs.state().open_dirs.is_empty());
        // Stale epoch 0 request must fail with -ESTALE and leave open_files empty.
        let stale = fs.handle_fuse_at_epoch(&make_hdr(FUSE_LOOKUP, 90, ROOT_INODE, b"work\0"), 0).unwrap();
        assert_eq!(i32::from_le_bytes(stale[4..8].try_into().unwrap()), -LINUX_ESTALE);
        let mut rbody = Vec::new();
        rbody.extend_from_slice(&fh.to_le_bytes());
        rbody.extend_from_slice(&0u64.to_le_bytes());
        rbody.extend_from_slice(&16u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READ, 10, file_ino, &rbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EBADF);
        // Share root still resolves after reset and subsequent open gets a strictly higher fh.
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 11, ROOT_INODE, b"work\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 12, dir_ino, b"a.txt\0")).unwrap();
        let file_ino2 = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 13, file_ino2, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let fh2 = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        assert!(fh2 > fh, "fh must stay monotonic across device reset");

        // 5. Open-file slot reservation prevents creating/truncating a file when capped.
        let capped = VirtioFs::new(Share {
            tag: "kiri-mac".into(),
            dirs: vec![crate::ShareDir { name: "work".into(), dir: root.clone() }],
        })
        .with_max_open_files(1);
        let rep = capped.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"work\0")).unwrap();
        let cdir = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = capped.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, cdir, b"a.txt\0")).unwrap();
        let cfile = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = capped.handle_fuse(&make_hdr(FUSE_OPEN, 3, cfile, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let mut cnew = Vec::new();
        cnew.extend_from_slice(&2u32.to_le_bytes());
        cnew.extend_from_slice(&0o644u32.to_le_bytes());
        cnew.extend_from_slice(&0u32.to_le_bytes());
        cnew.extend_from_slice(&0u32.to_le_bytes());
        cnew.extend_from_slice(b"must-not-exist.txt\0");
        let rep = capped.handle_fuse(&make_hdr(FUSE_CREATE, 4, cdir, &cnew)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EMFILE);
        assert!(!root.join("must-not-exist.txt").exists(), "EMFILE must not create the file");

        // 6. READDIRPLUS batch with offset > 0 re-stats live instead of returning stale size.
        std::fs::write(root.join("b.txt"), b"12").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 20, dir_ino, &[0u8; 8])).unwrap();
        let dfh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut rd0 = Vec::new();
        rd0.extend_from_slice(&dfh.to_le_bytes());
        rd0.extend_from_slice(&0u64.to_le_bytes());
        rd0.extend_from_slice(&200u32.to_le_bytes()); // small buffer so later entries spill to offset > 0
        let rep = fs.handle_fuse(&make_hdr(FUSE_READDIRPLUS, 21, dir_ino, &rd0)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        // Grow b.txt AFTER the offset==0 snapshot; later batch must observe the new size (7).
        std::fs::write(root.join("b.txt"), b"1234567").unwrap();
        let mut rd1 = Vec::new();
        rd1.extend_from_slice(&dfh.to_le_bytes());
        rd1.extend_from_slice(&1u64.to_le_bytes());
        rd1.extend_from_slice(&8192u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READDIRPLUS, 22, dir_ino, &rd1)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        // Scan READDIRPLUS entries for b.txt and check its fuse_attr.size == 7.
        let mut pos = 16usize;
        let mut found_b_size = None;
        while pos + 152 <= rep.len() {
            let attr_size = u64::from_le_bytes(rep[pos + 48..pos + 56].try_into().unwrap());
            let namelen = u32::from_le_bytes(rep[pos + 144..pos + 148].try_into().unwrap()) as usize;
            let name = &rep[pos + 152..pos + 152 + namelen];
            if name == b"b.txt" {
                found_b_size = Some(attr_size);
                break;
            }
            pos += (152 + namelen + 7) & !7;
        }
        assert_eq!(found_b_size, Some(7), "READDIRPLUS offset > 0 must re-stat live instead of serving stale size");

        // 7. Stale-epoch RELEASE and RELEASEDIR must return -ESTALE and leave
        //    post-reset open handles untouched.
        let stale_rel = fs.handle_fuse_at_epoch(&make_hdr(FUSE_RELEASE, 23, file_ino2, &fh2.to_le_bytes()), 0).unwrap();
        assert_eq!(i32::from_le_bytes(stale_rel[4..8].try_into().unwrap()), -LINUX_ESTALE);
        assert!(fs.state().open_files.contains_key(&fh2), "stale RELEASE must not remove post-reset fh");
        let stale_rdir = fs.handle_fuse_at_epoch(&make_hdr(FUSE_RELEASEDIR, 24, dir_ino, &dfh.to_le_bytes()), 0).unwrap();
        assert_eq!(i32::from_le_bytes(stale_rdir[4..8].try_into().unwrap()), -LINUX_ESTALE);
        assert!(fs.state().open_dirs.contains_key(&dfh), "stale RELEASEDIR must not remove post-reset dir fh");

        // 8. SETATTR (chmod) and GETXATTR on a FIFO must NOT open the FIFO or
        //    wake a host writer blocked in open(O_WRONLY).
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 25, dir_ino, b"waiter.fifo\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let fifo_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let writer_entered = Arc::new(AtomicBool::new(false));
        let writer_entered_bg = Arc::clone(&writer_entered);
        let writer_woke = Arc::new(AtomicBool::new(false));
        let writer_woke_bg = Arc::clone(&writer_woke);
        let fifo_for_writer = fifo_path.clone();
        let writer_thread = std::thread::spawn(move || {
            let cs = CString::new(fifo_for_writer.as_os_str().as_bytes()).unwrap();
            writer_entered_bg.store(true, Ordering::SeqCst);
            let fd = unsafe { libc::open(cs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            writer_woke_bg.store(true, Ordering::SeqCst);
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
        });
        while !writer_entered.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        std::thread::sleep(std::time::Duration::from_millis(40));
        assert!(!writer_woke.load(Ordering::SeqCst), "host FIFO writer should still be blocked");
        // FUSE_SETATTR(FATTR_MODE = 0640) on the FIFO.
        let mut sa = vec![0u8; 88];
        sa[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        sa[68..72].copy_from_slice(&0o640u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 26, fifo_ino, &sa)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "SETATTR on FIFO should succeed via fallback");
        // FUSE_GETXATTR on the FIFO (returns -ENODATA via XATTR_NOFOLLOW_ANY without opening).
        let mut gx = Vec::new();
        gx.extend_from_slice(&0u32.to_le_bytes());
        gx.extend_from_slice(&0u32.to_le_bytes());
        gx.extend_from_slice(b"user.kiri.test\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_GETXATTR, 27, fifo_ino, &gx)).unwrap();
        let gx_err = i32::from_le_bytes(rep[4..8].try_into().unwrap());
        assert!(gx_err == -LINUX_ENODATA || gx_err == 0, "unexpected GETXATTR err on FIFO: {gx_err}");
        std::thread::sleep(std::time::Duration::from_millis(40));
        assert!(
            !writer_woke.load(Ordering::SeqCst),
            "SETATTR/GETXATTR on FIFO must not wake a blocked host O_WRONLY writer"
        );
        // Unblock the host FIFO writer reliably by opening the read end
        // blocking (which pairs with the writer's O_WRONLY even if scheduled
        // late) and keeping `rfd` open until `writer_thread.join()` completes.
        let rfd = unsafe {
            libc::open(
                CString::new(fifo_path.as_os_str().as_bytes()).unwrap().as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC,
            )
        };
        assert!(rfd >= 0);
        writer_thread.join().unwrap();
        unsafe { libc::close(rfd) };

        // 9. READDIRPLUS offset > 0 follows a renamed directory via its nodeid
        //    instead of re-statting the stale pre-rename path or a replacement dir.
        let dir_a = root.join("dir_a");
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::write(dir_a.join("f1.txt"), b"one").unwrap();
        std::fs::write(dir_a.join("f2.txt"), b"real-renamed-content").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 30, dir_ino, b"dir_a\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let dir_a_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 31, dir_a_ino, &[0u8; 8])).unwrap();
        let dir_a_fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        // Batch 0 with small buffer so remaining entries spill to offset > 0.
        let mut rda0 = Vec::new();
        rda0.extend_from_slice(&dir_a_fh.to_le_bytes());
        rda0.extend_from_slice(&0u64.to_le_bytes());
        rda0.extend_from_slice(&200u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READDIRPLUS, 32, dir_a_ino, &rda0)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        // Rename dir_a -> dir_b through FUSE_RENAME, then place a decoy dir at dir_a.
        let mut ren = Vec::new();
        ren.extend_from_slice(&dir_ino.to_le_bytes());
        ren.extend_from_slice(b"dir_a\0dir_b\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME, 33, dir_ino, &ren)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::create_dir(&dir_a).unwrap();
        std::fs::write(dir_a.join("f2.txt"), b"X").unwrap(); // decoy size 1 != 20
        // Batch 1 (offset > 0) must follow dir_a_ino to dir_b and report size 20.
        let mut rda1 = Vec::new();
        rda1.extend_from_slice(&dir_a_fh.to_le_bytes());
        rda1.extend_from_slice(&1u64.to_le_bytes());
        rda1.extend_from_slice(&8192u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READDIRPLUS, 34, dir_a_ino, &rda1)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let mut pos = 16usize;
        let mut found_f2 = None;
        while pos + 152 <= rep.len() {
            let entry_nodeid = u64::from_le_bytes(rep[pos..pos + 8].try_into().unwrap());
            let attr_size = u64::from_le_bytes(rep[pos + 48..pos + 56].try_into().unwrap());
            let namelen = u32::from_le_bytes(rep[pos + 144..pos + 148].try_into().unwrap()) as usize;
            let name = &rep[pos + 152..pos + 152 + namelen];
            if name == b"f2.txt" {
                found_f2 = Some((entry_nodeid, attr_size));
                break;
            }
            pos += (152 + namelen + 7) & !7;
        }
        let (f2_ino, f2_size) = found_f2.expect("f2.txt must not be dropped when dir is renamed");
        assert_eq!(f2_size, 20, "READDIRPLUS offset > 0 must stat dir_b/f2.txt, not decoy dir_a/f2.txt");
        let f2_alias = fs.state().inodes.get(&f2_ino).unwrap().primary_alias().unwrap().1.clone();
        assert_eq!(f2_alias, PathBuf::from("dir_b/f2.txt"));

        // 10. Rename and RENAME_EXCHANGE over a destination replaced on the host
        //     must evict/swap stale cached entries and keep the moved inode reachable.
        std::fs::write(root.join("cfg.json"), b"old-cfg").unwrap();
        std::fs::write(root.join("cfg.tmp"), b"new-cfg").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 35, dir_ino, b"cfg.json\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 36, dir_ino, b"cfg.tmp\0")).unwrap();
        let tmp_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        // Host atomically replaces cfg.json with a fresh inode before guest rename.
        std::fs::write(root.join("cfg.host"), b"host-cfg").unwrap();
        std::fs::rename(root.join("cfg.host"), root.join("cfg.json")).unwrap();
        let mut r_stale = Vec::new();
        r_stale.extend_from_slice(&dir_ino.to_le_bytes());
        r_stale.extend_from_slice(b"cfg.tmp\0cfg.json\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME, 37, dir_ino, &r_stale)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        // Moved inode `tmp_ino` must still be openable at cfg.json!
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 38, tmp_ino, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "moved inode lost after stale-dest rename");
        assert_eq!(fs.state().path_to_ino.get(&(0, PathBuf::from("cfg.json"))), Some(&tmp_ino));

        // Same for RENAME_EXCHANGE when one side was replaced on the host.
        std::fs::write(root.join("ex_a"), b"ex-a").unwrap();
        std::fs::write(root.join("ex_b"), b"ex-b").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 39, dir_ino, b"ex_a\0")).unwrap();
        let ex_a_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 40, dir_ino, b"ex_b\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        std::fs::write(root.join("ex_b_host"), b"ex-b-host").unwrap();
        std::fs::rename(root.join("ex_b_host"), root.join("ex_b")).unwrap();
        let mut r_ex = Vec::new();
        r_ex.extend_from_slice(&dir_ino.to_le_bytes());
        r_ex.extend_from_slice(&LINUX_RENAME_EXCHANGE.to_le_bytes());
        r_ex.extend_from_slice(&0u32.to_le_bytes());
        r_ex.extend_from_slice(b"ex_a\0ex_b\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME2, 41, dir_ino, &r_ex)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 42, ex_a_ino, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "exchanged inode lost after stale-dest exchange");
        assert_eq!(fs.state().path_to_ino.get(&(0, PathBuf::from("ex_b"))), Some(&ex_a_ino));

        // 11. Failing rename whose parent dir was removed on the host must fail
        //     immediately instead of waiting on its own NsGenGuard (~800ms).
        let gone_parent = root.join("gone_parent");
        std::fs::create_dir(&gone_parent).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 43, dir_ino, b"gone_parent\0")).unwrap();
        let gone_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        std::fs::remove_dir(&gone_parent).unwrap();
        let mut r_gone = Vec::new();
        r_gone.extend_from_slice(&dir_ino.to_le_bytes());
        r_gone.extend_from_slice(b"x\0y\0");
        let t0 = Instant::now();
        let rep = fs.handle_fuse(&make_hdr(FUSE_RENAME, 44, gone_ino, &r_gone)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_ENOENT);
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "failing rename waited on its own NsGenGuard: {:?}",
            t0.elapsed()
        );

        // 12. Stale host-replaced entries + concurrent unrelated creates must
        //     never produce a pathless inode across READDIRPLUS, LOOKUP, or MKDIR.
        std::fs::write(root.join("stale_file.txt"), b"v1").unwrap();
        std::fs::create_dir(root.join("stale_dir")).unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 45, dir_ino, b"stale_file.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 46, dir_ino, b"stale_dir\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        // Host replaces stale_file.txt and removes stale_dir without FORGET.
        std::fs::write(root.join("stale_file.new"), b"v2-replaced").unwrap();
        std::fs::rename(root.join("stale_file.new"), root.join("stale_file.txt")).unwrap();
        std::fs::remove_dir(root.join("stale_dir")).unwrap();
        // Bump mut_gen via an unrelated create, then recreate stale_dir and
        // lookup/readdirplus stale_file.txt.
        let mut c_unrel = Vec::new();
        c_unrel.extend_from_slice(&2u32.to_le_bytes());
        c_unrel.extend_from_slice(&0o644u32.to_le_bytes());
        c_unrel.extend_from_slice(&0u32.to_le_bytes());
        c_unrel.extend_from_slice(&0u32.to_le_bytes());
        c_unrel.extend_from_slice(b"unrelated.txt\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_CREATE, 47, dir_ino, &c_unrel)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let mut mk_stale = Vec::new();
        mk_stale.extend_from_slice(&0o755u32.to_le_bytes());
        mk_stale.extend_from_slice(&0u32.to_le_bytes());
        mk_stale.extend_from_slice(b"stale_dir\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_MKDIR, 48, dir_ino, &mk_stale)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let new_dir_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        assert!(!fs.state().inodes.get(&new_dir_ino).unwrap().paths.is_empty());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 49, dir_ino, b"stale_file.txt\0")).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let new_file_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 50, new_file_ino, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "host-replaced file must be openable");
        // READDIRPLUS over the directory after unrelated creates also resolves
        // valid openable nodeids (never pathless). Release `dir_a_fh` first
        // since this test instance caps `max_open_dirs` at 2.
        let rep = fs.handle_fuse(&make_hdr(FUSE_RELEASEDIR, 51, dir_a_ino, &dir_a_fh.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPENDIR, 52, dir_ino, &[0u8; 8])).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let rd_fh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut rd_body = Vec::new();
        rd_body.extend_from_slice(&rd_fh.to_le_bytes());
        rd_body.extend_from_slice(&0u64.to_le_bytes());
        rd_body.extend_from_slice(&8192u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_READDIRPLUS, 53, dir_ino, &rd_body)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let mut pos = 16usize;
        let mut found_stale_file = None;
        let mut found_stale_dir = None;
        while pos + 152 <= rep.len() {
            let entry_nodeid = u64::from_le_bytes(rep[pos..pos + 8].try_into().unwrap());
            let namelen = u32::from_le_bytes(rep[pos + 144..pos + 148].try_into().unwrap()) as usize;
            let name = &rep[pos + 152..pos + 152 + namelen];
            if entry_nodeid != 0 {
                assert!(
                    !fs.state().inodes.get(&entry_nodeid).unwrap().paths.is_empty(),
                    "READDIRPLUS must never return a pathless inode"
                );
            }
            if name == b"stale_file.txt" {
                found_stale_file = Some(entry_nodeid);
            } else if name == b"stale_dir" {
                found_stale_dir = Some(entry_nodeid);
            }
            pos += (152 + namelen + 7) & !7;
        }
        let rd_file_ino = found_stale_file.expect("READDIRPLUS must include stale_file.txt");
        assert_ne!(rd_file_ino, 0, "uncontended READDIRPLUS must return nonzero nodeid for stale_file.txt");
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 54, rd_file_ino, &0u32.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0, "READDIRPLUS file nodeid must be openable");
        let rd_dir_ino = found_stale_dir.expect("READDIRPLUS must include stale_dir");
        assert_ne!(rd_dir_ino, 0, "uncontended READDIRPLUS must return nonzero nodeid for stale_dir");

        // 13. take_fds_for_close marks the device closing so opened_root never
        //     re-caches root fds during VM teardown.
        let drained = fs.take_fds_for_close();
        assert!(!drained.is_empty());
        drop(drained);
        assert_eq!(fs.opened_root(0).unwrap_err(), LINUX_EIO);
        assert!(fs.roots[0].opened.lock().unwrap().is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_parent_rename_does_not_leave_stale_child_paths_or_false_enoent() {
        let base = std::env::temp_dir().join(format!("kiri-hvf-fs-race-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("share");
        let parent = root.join("p1");
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::write(parent.join("seed.txt"), b"seed").unwrap();

        let fs = Arc::new(VirtioFs::new(Share {
            tag: "kiri-mac".into(),
            dirs: vec![ShareDir { name: "work".into(), dir: root.clone() }],
        }));
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 1, ROOT_INODE, b"work\0")).unwrap();
        let root_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, root_ino, b"p1\0")).unwrap();
        let parent_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 3, parent_ino, b"seed.txt\0")).unwrap();
        let seed_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        let done = Arc::new(AtomicBool::new(false));
        let fs_ren = Arc::clone(&fs);
        let done_ren = Arc::clone(&done);
        let renamer = std::thread::spawn(move || {
            let mut at_p1 = true;
            let mut seq = 100u64;
            while !done_ren.load(Ordering::Acquire) {
                let mut body = Vec::new();
                body.extend_from_slice(&root_ino.to_le_bytes());
                if at_p1 {
                    body.extend_from_slice(b"p1\0p2\0");
                } else {
                    body.extend_from_slice(b"p2\0p1\0");
                }
                let rep = fs_ren.handle_fuse(&make_hdr(FUSE_RENAME, seq, root_ino, &body)).unwrap();
                assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
                at_p1 = !at_p1;
                seq += 1;
            }
        });

        let mut created = Vec::new();
        for i in 0..40u64 {
            // MKDIR under the moving parent must index at the parent's current path.
            let mut mk = Vec::new();
            mk.extend_from_slice(&0o755u32.to_le_bytes());
            mk.extend_from_slice(&0u32.to_le_bytes());
            mk.extend_from_slice(format!("sub-{i}\0").as_bytes());
            let rep = fs.handle_fuse(&make_hdr(FUSE_MKDIR, 1000 + i, parent_ino, &mk)).unwrap();
            assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
            let child_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
            created.push((child_ino, format!("sub-{i}")));

            // GETATTR on an existing file inside the moving parent must not fail ENOENT.
            let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 2000 + i, seed_ino, &[0u8; 16])).unwrap();
            assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        }
        done.store(true, Ordering::Release);
        renamer.join().unwrap();

        // After renames stop, every created child directory must be live and
        // reachable by its nodeid (GETATTR) with a path matching its parent.
        let parent_alias = fs.state().inodes.get(&parent_ino).unwrap().primary_alias().unwrap().1.clone();
        for (idx, (child_ino, name)) in created.iter().enumerate() {
            let rep = fs.handle_fuse(&make_hdr(FUSE_GETATTR, 3000 + idx as u64, *child_ino, &[0u8; 16])).unwrap();
            assert_eq!(
                i32::from_le_bytes(rep[4..8].try_into().unwrap()),
                0,
                "child {name} lost after concurrent parent rename"
            );
            let child_alias = fs.state().inodes.get(child_ino).unwrap().primary_alias().unwrap().1.clone();
            assert_eq!(child_alias, parent_alias.join(name));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn virtio_fs_fallocate_mode0_returns_eopnotsupp_and_modes_strip_suid_sgid() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!("kiri-hvf-fs-hardening-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("grow.txt"), b"0123456789abcdef").unwrap();

        let fs = VirtioFs::new(Share {
            tag: "kiri-mac".to_owned(),
            dirs: vec![ShareDir { name: "proj".to_owned(), dir: base.clone() }],
        });
        let init = fs.handle_fuse(&make_hdr(FUSE_INIT, 1, 0, &[7, 0, 0, 0, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).unwrap();
        assert_eq!(i32::from_le_bytes(init[4..8].try_into().unwrap()), 0);

        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 2, 1, b"proj\0")).unwrap();
        let proj_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());

        // 1. FUSE_FALLOCATE mode 0 returns EOPNOTSUPP and never truncates host data.
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 3, proj_ino, b"grow.txt\0")).unwrap();
        let grow_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 4, grow_ino, &2u32.to_le_bytes())).unwrap();
        let gfh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut fbody = Vec::new();
        fbody.extend_from_slice(&gfh.to_le_bytes());
        fbody.extend_from_slice(&0u64.to_le_bytes());
        fbody.extend_from_slice(&4u64.to_le_bytes());
        fbody.extend_from_slice(&0u32.to_le_bytes()); // mode 0
        fbody.extend_from_slice(&0u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_FALLOCATE, 5, grow_ino, &fbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EOPNOTSUPP);
        assert_eq!(std::fs::read(base.join("grow.txt")).unwrap(), b"0123456789abcdef");

        // 2. FUSE_CREATE and FUSE_SETATTR strip S_ISUID (0o4000) and S_ISGID (0o2000).
        let mut cbody = Vec::new();
        cbody.extend_from_slice(&2u32.to_le_bytes()); // flags
        cbody.extend_from_slice(&0o6755u32.to_le_bytes()); // mode with suid + sgid
        cbody.extend_from_slice(&0u32.to_le_bytes()); // umask
        cbody.extend_from_slice(&0u32.to_le_bytes()); // open_flags
        cbody.extend_from_slice(b"suid.bin\0");
        let rep = fs.handle_fuse(&make_hdr(FUSE_CREATE, 6, proj_ino, &cbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let suid_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mode = std::fs::metadata(base.join("suid.bin")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode & 0o6000, 0, "FUSE_CREATE must strip S_ISUID/S_ISGID: {mode:#o}");

        let mut sbody = vec![0u8; 88];
        sbody[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        sbody[64..68].copy_from_slice(&0o7755u32.to_le_bytes());
        let rep = fs.handle_fuse(&make_hdr(FUSE_SETATTR, 7, suid_ino, &sbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let mode2 = std::fs::metadata(base.join("suid.bin")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode2 & 0o6000, 0, "FUSE_SETATTR must strip S_ISUID/S_ISGID: {mode2:#o}");

        let _ = std::fs::remove_dir_all(&base);
    }
}
