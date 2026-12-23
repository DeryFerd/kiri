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

use crate::Share;

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VRING_DESC_F_WRITE, VirtQueue, VirtioDevice};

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

// Linux fallocate mode bits (include/uapi/linux/falloc.h)
const LINUX_FALLOC_FL_KEEP_SIZE: u32 = 0x01;
const LINUX_FALLOC_FL_PUNCH_HOLE: u32 = 0x02;

// Linux lseek whence values (differ from macOS where SEEK_HOLE=3, SEEK_DATA=4)
const LINUX_SEEK_SET: u32 = 0;
const LINUX_SEEK_CUR: u32 = 1;
const LINUX_SEEK_END: u32 = 2;
const LINUX_SEEK_DATA: u32 = 3;
const LINUX_SEEK_HOLE: u32 = 4;

// macOS Darwin fcntl flags not always exported by libc
const MAC_O_SYMLINK: libc::c_int = 0x0020_0000;
const MAC_O_NOFOLLOW_ANY: libc::c_int = 0x2000_0000;
const MAC_O_SEARCH: libc::c_int = 0x4000_0000 | libc::O_DIRECTORY;

// macOS msdosfs assigns FILENO_EMPTY (999999999) to every 0-byte file on older macOS
const MSDOSFS_FILENO_EMPTY: u64 = 999_999_999;

// Cap guest open-file descriptors so containers cannot exhaust the daemon's
// RLIMIT_NOFILE budget (which also serves the Docker API, vsock and NAT).
const DEFAULT_MAX_OPEN_FILES: usize = 4096;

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
}

struct OpenDir {
    nodeid: u64,
    snap: Vec<DirEntrySnap>,
}

struct OpenFile {
    fd: OwnedFd,
    nodeid: u64,
    writable: bool,
}

type HostKey = (libc::dev_t, libc::ino_t);

struct ShareRoot {
    name: String,
    dir: PathBuf,
    ino: u64,
    dir_fd: Option<OwnedFd>,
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
    Fd(libc::c_int, Option<OwnedFd>),
    ConfinedPath(PathBuf),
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

pub struct VirtioFs {
    tag: [u8; 36],
    roots: Vec<ShareRoot>,
    primary_dev: Option<libc::dev_t>,
    inodes: HashMap<u64, InodeEntry>,
    host_to_ino: HashMap<HostKey, u64>,
    path_to_ino: HashMap<(usize, PathBuf), u64>,
    dir_children: HashMap<(usize, PathBuf), HashSet<PathBuf>>,
    next_ino: u64,
    open_files: HashMap<u64, OpenFile>,
    open_dirs: HashMap<u64, OpenDir>,
    next_fh: u64,
    max_open_files: usize,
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
            let dir_fd = cstr_path(&d.dir).ok().and_then(|cs| {
                let fd = unsafe {
                    libc::open(cs.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
                };
                if fd >= 0 {
                    Some(unsafe { OwnedFd::from_raw_fd(fd) })
                } else {
                    None
                }
            });
            let st = dir_fd
                .as_ref()
                .and_then(|fd| fstat_fd(fd.as_raw_fd()).ok())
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
            roots.push(ShareRoot { name: d.name, dir: d.dir, ino, dir_fd });
        }

        Self {
            tag,
            roots,
            primary_dev,
            inodes,
            host_to_ino,
            path_to_ino,
            dir_children: HashMap::new(),
            next_ino,
            open_files: HashMap::new(),
            open_dirs: HashMap::new(),
            next_fh: 1,
            max_open_files: DEFAULT_MAX_OPEN_FILES,
        }
    }

    #[cfg(test)]
    fn with_max_open_files(mut self, max: usize) -> Self {
        self.max_open_files = max;
        self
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

    fn root_fd(&mut self, root_idx: usize) -> Result<libc::c_int, i32> {
        let r = self.roots.get_mut(root_idx).ok_or(LINUX_ENOENT)?;
        if let Some(fd) = &r.dir_fd {
            return Ok(fd.as_raw_fd());
        }
        let cs = cstr_path(&r.dir)?;
        let fd = unsafe {
            libc::open(cs.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
        };
        if fd < 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT)));
        }
        r.dir_fd = Some(unsafe { OwnedFd::from_raw_fd(fd) });
        Ok(r.dir_fd.as_ref().unwrap().as_raw_fd())
    }

    /// Opens `rel_dir` under `roots[root_idx]` for traversal (`*at` syscalls)
    /// without following any symlink in any component inside the share. Uses
    /// `O_SEARCH` so search-only (`0311`/`0111`) directories remain traversable.
    fn open_dir_confined(&mut self, root_idx: usize, rel_dir: &Path) -> Result<(libc::c_int, Option<OwnedFd>), i32> {
        let rfd = self.root_fd(root_idx)?;
        if rel_dir.as_os_str().is_empty() {
            return Ok((rfd, None));
        }
        let cs = cstr_path(rel_dir)?;
        let fd = unsafe {
            libc::openat(
                rfd,
                cs.as_ptr(),
                MAC_O_SEARCH | MAC_O_NOFOLLOW_ANY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT)));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let raw = owned.as_raw_fd();
        Ok((raw, Some(owned)))
    }

    /// Opens `rel_dir` readable (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY`) for
    /// directory listing (`fdopendir`) and `fsync`.
    fn open_dir_readable_confined(&mut self, root_idx: usize, rel_dir: &Path) -> Result<(libc::c_int, Option<OwnedFd>), i32> {
        let rfd = self.root_fd(root_idx)?;
        if rel_dir.as_os_str().is_empty() {
            return Ok((rfd, None));
        }
        let cs = cstr_path(rel_dir)?;
        let fd = unsafe {
            libc::openat(
                rfd,
                cs.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | MAC_O_NOFOLLOW_ANY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::ENOENT)));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let raw = owned.as_raw_fd();
        Ok((raw, Some(owned)))
    }

    /// `lstat` confined to `roots[root_idx]`: refuses symlinks in any parent
    /// component inside the share while inspecting the leaf itself without following it.
    fn lstat_confined(&mut self, root_idx: usize, rel: &Path) -> Result<libc::stat, i32> {
        let rfd = self.root_fd(root_idx)?;
        if rel.as_os_str().is_empty() {
            return fstat_fd(rfd);
        }
        let (parent, leaf) = split_parent_leaf(rel).ok_or(LINUX_EINVAL)?;
        let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
        let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(pfd, leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
        }
        Ok(st)
    }

    /// Finds the first live alias of `nodeid` whose confined `lstat` matches
    /// `host_key` (if known). Prevents stale or replaced aliases from hijacking
    /// `READLINK`, `LINK`, `ACCESS`, `SETATTR`, `XATTR`, or `STATFS`.
    fn resolve_verified_alias(&mut self, nodeid: u64) -> Result<(usize, PathBuf, libc::stat), i32> {
        let (aliases, host_key) = {
            let e = self.live_entry(nodeid)?;
            (e.paths.clone(), e.host_key)
        };
        if aliases.is_empty() {
            return Err(LINUX_ENOENT);
        }
        let mut best_err: Option<i32> = None;
        for (ridx, rel) in aliases {
            match self.lstat_confined(ridx, &rel) {
                Ok(st) => {
                    if host_key.is_none_or(|k| (st.st_dev, st.st_ino) == k) {
                        return Ok((ridx, rel, st));
                    }
                    if best_err.is_none() {
                        best_err = Some(LINUX_ENOENT);
                    }
                }
                Err(e) => {
                    if best_err.is_none() || (best_err == Some(LINUX_ENOENT) && e != LINUX_ENOENT) {
                        best_err = Some(e);
                    }
                }
            }
        }
        Err(best_err.unwrap_or(LINUX_ENOENT))
    }

    /// Refreshes `host_key` and `host_to_ino` when a filesystem such as FAT32
    /// or exFAT reassigns a file's `st_ino` on first write, truncate-to-zero,
    /// or empty-file rename.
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

    /// Opens a live cached node without following any symlink inside the share,
    /// without blocking on FIFOs, verifying `(st_dev, st_ino)` matches `host_key`
    /// BEFORE applying `O_TRUNC`.
    fn open_node_verified(&mut self, nodeid: u64, mflags: libc::c_int, allow_symlink: bool) -> Result<(OwnedFd, libc::stat), i32> {
        let (aliases, host_key) = {
            let e = self.live_entry(nodeid)?;
            (e.paths.clone(), e.host_key)
        };
        if aliases.is_empty() {
            return Err(LINUX_ENOENT);
        }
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
        let mut best_err: Option<i32> = None;
        let record_err = |best: &mut Option<i32>, e: i32| {
            if best.is_none() || (*best == Some(LINUX_ENOENT) && e != LINUX_ENOENT) {
                *best = Some(e);
            }
        };
        for (root_idx, rel) in aliases {
            let rfd = match self.root_fd(root_idx) {
                Ok(fd) => fd,
                Err(e) => {
                    record_err(&mut best_err, e);
                    continue;
                }
            };
            let cs = rel_cstr(&rel)?;
            let fd = unsafe { libc::openat(rfd, cs.as_ptr(), open_flags) };
            if fd < 0 {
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
                record_err(&mut best_err, LINUX_ENOENT);
                continue;
            }
            let ftype = st.st_mode & libc::S_IFMT;
            if !allow_symlink && (ftype == libc::S_IFIFO || ftype == libc::S_IFSOCK) {
                record_err(&mut best_err, LINUX_ENXIO);
                continue;
            }
            if want_trunc {
                if unsafe { libc::ftruncate(owned.as_raw_fd(), 0) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                if let Ok(after) = fstat_fd(owned.as_raw_fd()) {
                    st = after;
                    self.refresh_host_key(nodeid, &st);
                }
            }
            return Ok((owned, st));
        }
        Err(best_err.unwrap_or(LINUX_ENOENT))
    }

    fn xattr_target(&mut self, nodeid: u64) -> Result<XattrTarget, i32> {
        if let Some(fd) = self.any_open_fd_for_node(nodeid, false) {
            return Ok(XattrTarget::Fd(fd, None));
        }
        match self.open_node_verified(nodeid, libc::O_RDONLY, true) {
            Ok((fd, _st)) => {
                let raw = fd.as_raw_fd();
                Ok(XattrTarget::Fd(raw, Some(fd)))
            }
            Err(e) if e == LINUX_EACCES || e == LINUX_EOPNOTSUPP => {
                let (root_idx, rel, _st) = self.resolve_verified_alias(nodeid)?;
                let full = if rel.as_os_str().is_empty() {
                    self.roots[root_idx].dir.clone()
                } else {
                    self.roots[root_idx].dir.join(&rel)
                };
                Ok(XattrTarget::ConfinedPath(full))
            }
            Err(e) => Err(e),
        }
    }

    fn prune_empty_dir_children(&mut self, root_idx: usize, mut child: PathBuf) {
        while !child.as_os_str().is_empty() {
            // Keep `child` linked under its parent while it is still indexed or
            // still has cached descendants below it.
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
        // Detach any different inode previously mapped at `(root_idx, rel)` so
        // host-side replacements never leave stale aliases pointing here.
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

    /// Collects `root_rel` and all cached descendant relative paths under it using
    /// `dir_children`, touching only the actual subtree (O(subtree), not O(all_inodes)).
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

    fn mark_subtree_dead(&mut self, root_idx: usize, root_rel: &Path, skip: Option<(usize, &Path)>) {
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

    fn alloc_or_get_ino(&mut self, root_idx: usize, st: &libc::stat, rel: PathBuf) -> u64 {
        // Older macOS msdosfs empty files share FILENO_EMPTY: key by path so
        // two empty files never alias onto one FUSE inode.
        if is_msdos_empty_file(st) {
            if let Some(&ino) = self.path_to_ino.get(&(root_idx, rel.clone()))
                && let Some(e) = self.inodes.get_mut(&ino)
                && !e.dead
            {
                e.nlookup = e.nlookup.saturating_add(1);
                self.refresh_host_key(ino, st);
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
                // If another directory was previously cached at `(root_idx, rel)`
                // (e.g. host `rm -rf dir_b && mv dir_a dir_b`), mark that stale
                // subtree dead before moving `old_dir` into its place.
                if let Some(&prev_ino) = self.path_to_ino.get(&(root_idx, rel.clone()))
                    && prev_ino != ino
                {
                    self.mark_subtree_dead(root_idx, &rel, Some((old_root, &old_rel)));
                }
                self.move_subtree(old_root, &old_rel, root_idx, &rel);
            } else {
                // Hard link or host-renamed file: place the live `(root_idx, rel)`
                // alias first while keeping existing aliases intact across roots.
                self.index_add_path(ino, root_idx, rel);
            }
            return ino;
        }

        // If another inode was previously cached at `(root_idx, rel)` (e.g. host
        // `mv log log.1; touch log`), detach only the stale path mapping without
        // marking the moved inode dead so a later lookup of `log.1` re-attaches
        // to the original inode cleanly.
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

    fn snapshot_dir(&mut self, nodeid: u64) -> Result<Vec<DirEntrySnap>, i32> {
        let mut entries = Vec::new();
        if nodeid == ROOT_INODE {
            entries.push(DirEntrySnap { name: b".".to_vec(), ino: ROOT_INODE, dtype: libc::DT_DIR as u32, rel: None });
            entries.push(DirEntrySnap { name: b"..".to_vec(), ino: ROOT_INODE, dtype: libc::DT_DIR as u32, rel: None });
            for (idx, r) in self.roots.iter().enumerate() {
                let d_ino = r
                    .dir_fd
                    .as_ref()
                    .and_then(|fd| fstat_fd(fd.as_raw_fd()).ok())
                    .map(|st| self.guest_ino(&st))
                    .unwrap_or(r.ino);
                entries.push(DirEntrySnap {
                    name: r.name.as_bytes().to_vec(),
                    ino: d_ino,
                    dtype: libc::DT_DIR as u32,
                    rel: Some((idx, PathBuf::new())),
                });
            }
        } else {
            let (root_idx, dir_rel, dir_st) = self.resolve_verified_alias(nodeid)?;
            let dir_ino = self.guest_ino(&dir_st);
            // Open a fresh independent directory description via `openat(dfd, ".")`
            // (never `dup(dfd)`, which shares the long-lived share root's file offset
            // and would make the second listing of a share root come back empty).
            let (dfd, _guard) = self.open_dir_readable_confined(root_idx, &dir_rel)?;
            let list_fd = unsafe {
                libc::openat(
                    dfd,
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
            entries.push(DirEntrySnap { name: b".".to_vec(), ino: dir_ino, dtype: libc::DT_DIR as u32, rel: None });
            entries.push(DirEntrySnap { name: b"..".to_vec(), ino: dir_ino, dtype: libc::DT_DIR as u32, rel: None });
            loop {
                let dent = unsafe { libc::readdir(dirp) };
                if dent.is_null() {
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
                if unsafe { libc::fstatat(dfd, leaf_cs.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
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
                    });
                }
            }
            unsafe { libc::closedir(dirp) };
        }
        Ok(entries)
    }

    fn forget_one(&mut self, ino: u64, nlookup: u64) {
        if ino == ROOT_INODE || self.roots.iter().any(|r| r.ino == ino) {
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

    fn any_open_fd_for_node(&self, nodeid: u64, require_writable: bool) -> Option<libc::c_int> {
        let e = self.inodes.get(&nodeid)?;
        for &fh in &e.open_fhs {
            if let Some(of) = self.open_files.get(&fh)
                && (!require_writable || of.writable)
            {
                return Some(of.fd.as_raw_fd());
            }
        }
        None
    }

    fn resolve_child(&self, parent: u64, name: &OsStr) -> Result<(usize, PathBuf), i32> {
        if parent == ROOT_INODE {
            for (idx, r) in self.roots.iter().enumerate() {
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

    fn handle_fuse(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 40 {
            return None;
        }
        let opcode = u32::from_le_bytes(req[4..8].try_into().unwrap());
        let unique = u64::from_le_bytes(req[8..16].try_into().unwrap());
        let nodeid = u64::from_le_bytes(req[16..24].try_into().unwrap());
        let caller = Caller { uid: u32::from_le_bytes(req[24..28].try_into().unwrap()), gid: u32::from_le_bytes(req[28..32].try_into().unwrap()) };
        let body = &req[40..];

        // FORGET / BATCH_FORGET have no reply in FUSE.
        if opcode == FUSE_FORGET {
            if body.len() >= 8 {
                let nlookup = u64::from_le_bytes(body[0..8].try_into().unwrap());
                self.forget_one(nodeid, nlookup);
            }
            return None;
        }
        if opcode == FUSE_BATCH_FORGET {
            if body.len() >= 8 {
                let count = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                for i in 0..count {
                    let off = 8 + i * 16;
                    if off + 16 <= body.len() {
                        let ino = u64::from_le_bytes(body[off..off + 8].try_into().unwrap());
                        let nl = u64::from_le_bytes(body[off + 8..off + 16].try_into().unwrap());
                        self.forget_one(ino, nl);
                    }
                }
            }
            return None;
        }

        let mut payload = Vec::new();
        let res = self.dispatch(opcode, nodeid, caller, body, &mut payload);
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

    fn dispatch(&mut self, opcode: u32, nodeid: u64, caller: Caller, body: &[u8], out: &mut Vec<u8>) -> Result<(), i32> {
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
                let (root_idx, child_rel) = self.resolve_child(nodeid, name)?;
                let st = self.lstat_confined(root_idx, &child_rel)?;
                let ino = self.alloc_or_get_ino(root_idx, &st, child_rel);
                let attr_ino = self.guest_ino(&st);
                encode_entry_out(out, ino, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_GETATTR => {
                out.extend_from_slice(&ATTR_TTL_SECS.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes()); // attr_valid_nsec
                out.extend_from_slice(&0u32.to_le_bytes()); // dummy
                if nodeid == ROOT_INODE {
                    encode_root_attr(out, self.roots.len());
                    return Ok(());
                }
                if body.len() >= 16 {
                    let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                    let fh = u64::from_le_bytes(body[8..16].try_into().unwrap());
                    if flags & FUSE_GETATTR_FH != 0
                        && let Some(of) = self.open_files.get(&fh).filter(|of| of.nodeid == nodeid)
                    {
                        let st = fstat_fd(of.fd.as_raw_fd())?;
                        let attr_ino = self.guest_ino(&st);
                        encode_fuse_attr(out, attr_ino, &st, caller);
                        return Ok(());
                    }
                }
                if let Some(fd) = self.any_open_fd_for_node(nodeid, false) {
                    let st = fstat_fd(fd)?;
                    let attr_ino = self.guest_ino(&st);
                    encode_fuse_attr(out, attr_ino, &st, caller);
                    return Ok(());
                }
                let (_ridx, _rel, st) = self.resolve_verified_alias(nodeid)?;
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
                let explicit_fd = if valid & FATTR_FH != 0 {
                    self.open_files
                        .get(&fh)
                        .filter(|of| of.nodeid == nodeid)
                        .map(|of| (of.fd.as_raw_fd(), of.writable))
                } else {
                    None
                };

                let owned_tmp: Option<OwnedFd>;
                let mut target_fd: Option<libc::c_int> = None;
                if let Some((fd, writable)) = explicit_fd
                    && (!need_write || writable)
                {
                    owned_tmp = None;
                    target_fd = Some(fd);
                } else if let Some(fd) = self.any_open_fd_for_node(nodeid, need_write) {
                    owned_tmp = None;
                    target_fd = Some(fd);
                } else {
                    let mflags = if need_write { libc::O_WRONLY } else { libc::O_RDONLY };
                    match self.open_node_verified(nodeid, mflags, !need_write) {
                        Ok((fd, _st)) => {
                            let raw = fd.as_raw_fd();
                            owned_tmp = Some(fd);
                            target_fd = Some(raw);
                        }
                        Err(e) if !need_write && (e == LINUX_EACCES || e == LINUX_EOPNOTSUPP) => {
                            // Unreadable (`chmod 000`) file or Unix domain socket: fall back to
                            // confined `*at(..., AT_SYMLINK_NOFOLLOW)` after verifying host_key.
                            owned_tmp = None;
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
                    if need_write {
                        let rc = unsafe { libc::ftruncate(tfd, size as libc::off_t) };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    if valid & FATTR_MODE != 0 {
                        let rc = unsafe { libc::fchmod(tfd, (mode & 0o7777) as libc::mode_t) };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    if valid & (FATTR_UID | FATTR_GID) != 0 {
                        let new_uid = if valid & FATTR_UID != 0 { uid } else { u32::MAX };
                        let new_gid = if valid & FATTR_GID != 0 { gid } else { u32::MAX };
                        // Unprivileged macOS daemon cannot chown to arbitrary host uids;
                        // ignore EPERM so guest virtual ownership (kernel patch 0009) works cleanly.
                        let rc = unsafe { libc::fchown(tfd, new_uid, new_gid) };
                        if rc != 0 {
                            let e = io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
                            if e != libc::EPERM {
                                return Err(macos_to_linux_errno(e));
                            }
                        }
                    }
                    if let Some(times) = &times_opt {
                        let rc = unsafe { libc::futimens(tfd, times.as_ptr()) };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    let st = fstat_fd(tfd)?;
                    drop(owned_tmp);
                    if need_write {
                        self.refresh_host_key(nodeid, &st);
                    }
                    st
                } else {
                    let (root_idx, rel, _st_cur) = self.resolve_verified_alias(nodeid)?;
                    let (parent, leaf) = split_parent_leaf(&rel).ok_or(LINUX_EACCES)?;
                    let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                    let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                    if valid & FATTR_MODE != 0 {
                        let rc = unsafe {
                            libc::fchmodat(pfd, leaf_cs.as_ptr(), (mode & 0o7777) as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW)
                        };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    if valid & (FATTR_UID | FATTR_GID) != 0 {
                        let new_uid = if valid & FATTR_UID != 0 { uid } else { u32::MAX };
                        let new_gid = if valid & FATTR_GID != 0 { gid } else { u32::MAX };
                        let rc = unsafe {
                            libc::fchownat(pfd, leaf_cs.as_ptr(), new_uid, new_gid, libc::AT_SYMLINK_NOFOLLOW)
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
                            libc::utimensat(pfd, leaf_cs.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW)
                        };
                        if rc != 0 {
                            return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                        }
                    }
                    let mut st_after: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstatat(pfd, leaf_cs.as_ptr(), &mut st_after, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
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
                let (root_idx, rel, _st) = self.resolve_verified_alias(nodeid)?;
                let (parent, leaf) = split_parent_leaf(&rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let mut buf = vec![0u8; 4096];
                let n = unsafe { libc::readlinkat(pfd, leaf_cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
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
                let (root_idx, link_rel) = self.resolve_child(nodeid, name)?;
                let (parent, leaf) = split_parent_leaf(&link_rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::symlinkat(target_cs.as_ptr(), pfd, leaf_cs.as_ptr()) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let st = self.lstat_confined(root_idx, &link_rel)?;
                let ino = self.alloc_or_get_ino(root_idx, &st, link_rel);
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
                let (root_idx, child_rel) = self.resolve_child(nodeid, name)?;
                let (parent, leaf) = split_parent_leaf(&child_rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let effective = (mode & !umask) & 0o7777;
                if unsafe { libc::mkdirat(pfd, leaf_cs.as_ptr(), effective as libc::mode_t) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                // Apply exact guest-masked mode so the daemon's host umask does
                // not double-mask permissions (FUSE_DONT_MASK).
                unsafe {
                    let _ = libc::fchmodat(pfd, leaf_cs.as_ptr(), effective as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW);
                }
                let st = self.lstat_confined(root_idx, &child_rel)?;
                let ino = self.alloc_or_get_ino(root_idx, &st, child_rel);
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
                let (root_idx, child_rel) = self.resolve_child(nodeid, name)?;
                let (parent, leaf) = split_parent_leaf(&child_rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let effective = (mode & !umask) & 0o7777;
                let ftype = mode & u32::from(libc::S_IFMT);
                if ftype == u32::from(libc::S_IFIFO) {
                    let rc = if let Some(mkfifoat) = mkfifoat_fn() {
                        unsafe { mkfifoat(pfd, leaf_cs.as_ptr(), effective as libc::mode_t) }
                    } else {
                        let full_cs = cstr_path(&self.roots[root_idx].dir.join(&child_rel))?;
                        unsafe { libc::mkfifo(full_cs.as_ptr(), effective as libc::mode_t) }
                    };
                    if rc != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    unsafe {
                        let _ = libc::fchmodat(pfd, leaf_cs.as_ptr(), effective as libc::mode_t, libc::AT_SYMLINK_NOFOLLOW);
                    }
                } else if ftype == 0 || ftype == u32::from(libc::S_IFREG) {
                    let fd = unsafe {
                        libc::openat(
                            pfd,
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
                let st = self.lstat_confined(root_idx, &child_rel)?;
                let ino = self.alloc_or_get_ino(root_idx, &st, child_rel);
                let attr_ino = self.guest_ino(&st);
                encode_entry_out(out, ino, attr_ino, &st, caller);
                Ok(())
            }
            FUSE_UNLINK => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let name = validate_name(body)?;
                let (root_idx, child_rel) = self.resolve_child(nodeid, name)?;
                let st_before = self.lstat_confined(root_idx, &child_rel).ok();
                let (parent, leaf) = split_parent_leaf(&child_rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::unlinkat(pfd, leaf_cs.as_ptr(), 0) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                if let Some(ino) = self.index_remove_path(root_idx, &child_rel) {
                    let no_aliases_left = self.inodes.get(&ino).is_none_or(|e| e.paths.is_empty());
                    if no_aliases_left && st_before.is_none_or(|st| st.st_nlink <= 1) {
                        self.mark_node_dead(ino);
                    }
                }
                Ok(())
            }
            FUSE_RMDIR => {
                if nodeid == ROOT_INODE {
                    return Err(LINUX_EROFS);
                }
                let name = validate_name(body)?;
                let (root_idx, child_rel) = self.resolve_child(nodeid, name)?;
                let (parent, leaf) = split_parent_leaf(&child_rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::unlinkat(pfd, leaf_cs.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                self.mark_subtree_dead(root_idx, &child_rel, None);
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
                let (old_root, old_rel) = self.resolve_child(nodeid, oldname)?;
                let (new_root, new_rel) = self.resolve_child(newdir, newname)?;
                let old_st = self.lstat_confined(old_root, &old_rel).ok();
                let new_st = self.lstat_confined(new_root, &new_rel).ok();
                let same_inode = matches!(
                    (old_st, new_st),
                    (Some(a), Some(b))
                        if a.st_dev == b.st_dev
                            && a.st_ino == b.st_ino
                            && !is_msdos_empty_file(&a)
                            && ((old_root == new_root && old_rel == new_rel) || a.st_nlink > 1)
                );
                let (old_parent, old_leaf) = split_parent_leaf(&old_rel).ok_or(LINUX_EINVAL)?;
                let (new_parent, new_leaf) = split_parent_leaf(&new_rel).ok_or(LINUX_EINVAL)?;
                let (old_pfd, _old_guard) = self.open_dir_confined(old_root, old_parent)?;
                let (new_pfd, _new_guard) = self.open_dir_confined(new_root, new_parent)?;
                let old_cs = CString::new(old_leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let new_cs = CString::new(new_leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let rc = if flags != 0 {
                    let mut mac_flags: libc::c_uint = 0;
                    if flags & LINUX_RENAME_NOREPLACE != 0 {
                        mac_flags |= MAC_RENAME_EXCL;
                    }
                    if flags & LINUX_RENAME_EXCHANGE != 0 {
                        mac_flags |= MAC_RENAME_SWAP;
                    }
                    unsafe { renameatx_np(old_pfd, old_cs.as_ptr(), new_pfd, new_cs.as_ptr(), mac_flags) }
                } else {
                    unsafe { libc::renameat(old_pfd, old_cs.as_ptr(), new_pfd, new_cs.as_ptr()) }
                };
                if rc != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                if same_inode && (flags & LINUX_RENAME_EXCHANGE == 0) {
                    // POSIX rename between two hard links to the same file is a no-op;
                    // keep the live inode untouched.
                    return Ok(());
                }
                if flags & LINUX_RENAME_EXCHANGE != 0 {
                    let old_paths = self.collect_cached_subtree(old_root, &old_rel);
                    let new_paths = self.collect_cached_subtree(new_root, &new_rel);
                    let mut swap_entries = Vec::with_capacity(old_paths.len() + new_paths.len());
                    for p in old_paths {
                        if let Some(ino) = self.index_remove_path(old_root, &p) {
                            let dst = if p == old_rel {
                                new_rel.clone()
                            } else if let Ok(tail) = p.strip_prefix(&old_rel) {
                                new_rel.join(tail)
                            } else {
                                continue;
                            };
                            swap_entries.push((ino, new_root, dst));
                        }
                    }
                    for p in new_paths {
                        if let Some(ino) = self.index_remove_path(new_root, &p) {
                            let dst = if p == new_rel {
                                old_rel.clone()
                            } else if let Ok(tail) = p.strip_prefix(&new_rel) {
                                old_rel.join(tail)
                            } else {
                                continue;
                            };
                            swap_entries.push((ino, old_root, dst));
                        }
                    }
                    for (ino, dst_root, dst_rel) in swap_entries {
                        self.index_add_path(ino, dst_root, dst_rel);
                    }
                    if let Some(&ino) = self.path_to_ino.get(&(old_root, old_rel.clone()))
                        && let Ok(st) = self.lstat_confined(old_root, &old_rel)
                    {
                        self.refresh_host_key(ino, &st);
                    }
                    if let Some(&ino) = self.path_to_ino.get(&(new_root, new_rel.clone()))
                        && let Ok(st) = self.lstat_confined(new_root, &new_rel)
                    {
                        self.refresh_host_key(ino, &st);
                    }
                } else {
                    // Non-directory targets with remaining hard links (`st_nlink > 1`)
                    // stay live; overwritten directories (whose `st_nlink` is always
                    // >= 2 on POSIX/APFS) and last-link files must be marked dead.
                    if new_st.is_some_and(|st| (st.st_mode & libc::S_IFMT) != libc::S_IFDIR && st.st_nlink > 1) {
                        let _ = self.index_remove_path(new_root, &new_rel);
                    } else {
                        self.mark_subtree_dead(new_root, &new_rel, Some((old_root, old_rel.as_path())));
                    }
                    self.move_subtree(old_root, &old_rel, new_root, &new_rel);
                    if let Some(&ino) = self.path_to_ino.get(&(new_root, new_rel.clone()))
                        && let Ok(st) = self.lstat_confined(new_root, &new_rel)
                    {
                        self.refresh_host_key(ino, &st);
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
                let (old_root, old_rel, _st) = self.resolve_verified_alias(oldnodeid)?;
                let (new_root, new_rel) = self.resolve_child(nodeid, name)?;
                let (old_parent, old_leaf) = split_parent_leaf(&old_rel).ok_or(LINUX_EINVAL)?;
                let (new_parent, new_leaf) = split_parent_leaf(&new_rel).ok_or(LINUX_EINVAL)?;
                let (old_pfd, _old_guard) = self.open_dir_confined(old_root, old_parent)?;
                let (new_pfd, _new_guard) = self.open_dir_confined(new_root, new_parent)?;
                let old_cs = CString::new(old_leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                let new_cs = CString::new(new_leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::linkat(old_pfd, old_cs.as_ptr(), new_pfd, new_cs.as_ptr(), 0) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                let st = self.lstat_confined(new_root, &new_rel)?;
                let ino = self.alloc_or_get_ino(new_root, &st, new_rel);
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
                if self.open_files.len() >= self.max_open_files {
                    return Err(LINUX_EMFILE);
                }
                let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let mode = u32::from_le_bytes(body[4..8].try_into().unwrap());
                let umask = u32::from_le_bytes(body[8..12].try_into().unwrap());
                let name = validate_name(&body[16..])?;
                let (root_idx, child_rel) = self.resolve_child(nodeid, name)?;
                let (parent, leaf) = split_parent_leaf(&child_rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                // Strip O_APPEND: Darwin pwrite() ignores offset when O_APPEND
                // is set, whereas Linux FUSE passes the explicit write offset.
                let base_flags = linux_to_macos_open_flags(flags) & !libc::O_APPEND;
                let writable = (base_flags & libc::O_ACCMODE) != libc::O_RDONLY;
                let mflags = base_flags | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
                let effective = (mode & !umask) & 0o7777;
                let existed = self.lstat_confined(root_idx, &child_rel).is_ok();
                let fd = unsafe { libc::openat(pfd, leaf_cs.as_ptr(), mflags, effective as libc::c_uint) };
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
                let ino = self.alloc_or_get_ino(root_idx, &st, child_rel);
                let attr_ino = self.guest_ino(&st);
                let fh = self.next_fh;
                self.next_fh += 1;
                self.open_files.insert(fh, OpenFile { fd: owned, nodeid: ino, writable });
                if let Some(e) = self.inodes.get_mut(&ino) {
                    e.open_fhs.push(fh);
                }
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
                if self.open_files.len() >= self.max_open_files {
                    return Err(LINUX_EMFILE);
                }
                let flags = u32::from_le_bytes(body[0..4].try_into().unwrap());
                // Strip O_APPEND so Darwin pwrite() honors explicit FUSE_WRITE offsets.
                let mflags = linux_to_macos_open_flags(flags) & !(libc::O_CREAT | libc::O_APPEND);
                let writable = (mflags & libc::O_ACCMODE) != libc::O_RDONLY;
                let (owned, _st) = self.open_node_verified(nodeid, mflags, false)?;
                if flags & LINUX_O_NONBLOCK == 0 {
                    unsafe {
                        let cur = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
                        if cur >= 0 {
                            let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, cur & !libc::O_NONBLOCK);
                        }
                    }
                }
                let fh = self.next_fh;
                self.next_fh += 1;
                self.open_files.insert(fh, OpenFile { fd: owned, nodeid, writable });
                if let Some(e) = self.inodes.get_mut(&nodeid) {
                    e.open_fhs.push(fh);
                }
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
                let fd = self.open_files.get(&fh).ok_or(LINUX_EBADF)?.fd.as_raw_fd();
                let mut buf = vec![0u8; size.min(1024 * 1024)];
                let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), offset as libc::off_t) };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                out.extend_from_slice(&buf[..n as usize]);
                Ok(())
            }
            FUSE_WRITE => {
                if body.len() < 40 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let offset = u64::from_le_bytes(body[8..16].try_into().unwrap());
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let data = body.get(40..40 + size).ok_or(LINUX_EINVAL)?;
                let (fd, of_nodeid) = {
                    let of = self.open_files.get(&fh).ok_or(LINUX_EBADF)?;
                    (of.fd.as_raw_fd(), of.nodeid)
                };
                let n = unsafe { libc::pwrite(fd, data.as_ptr().cast(), data.len(), offset as libc::off_t) };
                if n < 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                if n > 0
                    && let Ok(st) = fstat_fd(fd)
                {
                    self.refresh_host_key(of_nodeid, &st);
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
                let fd = self.open_files.get(&fh).ok_or(LINUX_EBADF)?.fd.as_raw_fd();
                if unsafe { libc::fsync(fd) } != 0 {
                    return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                }
                Ok(())
            }
            FUSE_FSYNCDIR => {
                if body.len() < 8 {
                    return Err(LINUX_EINVAL);
                }
                let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let dir_nodeid = self.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.nodeid;
                if dir_nodeid != ROOT_INODE {
                    let (root_idx, rel, _st) = self.resolve_verified_alias(dir_nodeid)?;
                    let (dfd, _guard) = self.open_dir_readable_confined(root_idx, &rel)?;
                    if unsafe { libc::fsync(dfd) } != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                }
                Ok(())
            }
            FUSE_RELEASE => {
                if body.len() >= 8 {
                    let fh = u64::from_le_bytes(body[0..8].try_into().unwrap());
                    if let Some(of) = self.open_files.remove(&fh)
                        && let Some(e) = self.inodes.get_mut(&of.nodeid)
                    {
                        e.open_fhs.retain(|&h| h != fh);
                        if e.nlookup == 0 && e.open_fhs.is_empty() {
                            self.forget_one(of.nodeid, 0);
                        }
                    }
                }
                Ok(())
            }
            FUSE_OPENDIR => {
                if nodeid != ROOT_INODE {
                    let (_root_idx, _rel, st) = self.resolve_verified_alias(nodeid)?;
                    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                        return Err(macos_to_linux_errno(libc::ENOTDIR));
                    }
                }
                let fh = self.next_fh;
                self.next_fh += 1;
                // Snapshot lazily on READDIR/READDIRPLUS(offset == 0) so
                // concurrent creates between OPENDIR and getdents are never
                // missed or stamped into the guest's readdir snapshot cache.
                self.open_dirs.insert(fh, OpenDir { nodeid, snap: Vec::new() });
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
                let dir_nodeid = self.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.nodeid;
                if offset == 0 {
                    let fresh = self.snapshot_dir(dir_nodeid)?;
                    if let Some(od) = self.open_dirs.get_mut(&fh) {
                        od.snap = fresh;
                    }
                }
                let total_entries = self.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.snap.len();
                let mut i = offset;
                while i < total_entries {
                    let (name, snap_ino, dtype, rel) = {
                        let e = &self.open_dirs.get(&fh).ok_or(LINUX_EBADF)?.snap[i];
                        (e.name.clone(), e.ino, e.dtype, e.rel.clone())
                    };
                    let entry_hdr = if plus { 128 + 24 } else { 24 };
                    let rec_len = (entry_hdr + name.len() + 7) & !7;
                    if out.len() + rec_len > max_size {
                        break;
                    }
                    let reported_ino = if plus {
                        if let Some((ridx, p)) = rel {
                            let Ok(st) = self.lstat_confined(ridx, &p) else {
                                i += 1;
                                continue;
                            };
                            let ino = self.alloc_or_get_ino(ridx, &st, p);
                            let attr_ino = self.guest_ino(&st);
                            encode_entry_out(out, ino, attr_ino, &st, caller);
                            attr_ino
                        } else {
                            // "." and ".." in READDIRPLUS carry zero nodeid so kernel skips lookup ref.
                            out.extend_from_slice(&[0u8; 128]);
                            snap_ino
                        }
                    } else {
                        snap_ino
                    };
                    let next_off = (i + 1) as u64;
                    out.extend_from_slice(&reported_ino.to_le_bytes());
                    out.extend_from_slice(&next_off.to_le_bytes());
                    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
                    out.extend_from_slice(&dtype.to_le_bytes());
                    out.extend_from_slice(&name);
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
                    self.open_dirs.remove(&fh);
                }
                Ok(())
            }
            FUSE_STATFS => {
                let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
                let rc = if nodeid != ROOT_INODE
                    && let Ok((ridx, rel, st)) = self.resolve_verified_alias(nodeid)
                {
                    // Use confined `fstatvfs` on the directory itself (or parent
                    // directory for non-directories) so symlinks are never followed
                    // out of the share while submounts still report their own volume.
                    let dir_rel = if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                        rel.as_path()
                    } else {
                        rel.parent().unwrap_or_else(|| Path::new(""))
                    };
                    let (dfd, _guard) = self.open_dir_confined(ridx, dir_rel)?;
                    unsafe { libc::fstatvfs(dfd, &mut sv) }
                } else if let Ok(rfd) = self.root_fd(0) {
                    unsafe { libc::fstatvfs(rfd, &mut sv) }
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
                let (root_idx, rel, _st) = self.resolve_verified_alias(nodeid)?;
                if rel.as_os_str().is_empty() {
                    let cs = cstr_path(&self.roots[root_idx].dir)?;
                    if unsafe { libc::access(cs.as_ptr(), mask) } != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EACCES)));
                    }
                    return Ok(());
                }
                let (parent, leaf) = split_parent_leaf(&rel).ok_or(LINUX_EINVAL)?;
                let (pfd, _guard) = self.open_dir_confined(root_idx, parent)?;
                let leaf_cs = CString::new(leaf.as_bytes()).map_err(|_| LINUX_EINVAL)?;
                if unsafe { libc::faccessat(pfd, leaf_cs.as_ptr(), mask, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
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
                    let of = self.open_files.get(&fh).ok_or(LINUX_EBADF)?;
                    (of.fd.as_raw_fd(), of.nodeid)
                };
                if mode == 0 {
                    let st = fstat_fd(fd)?;
                    if end_off > st.st_size && unsafe { libc::ftruncate(fd, end_off) } != 0 {
                        return Err(macos_to_linux_errno(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)));
                    }
                    if let Ok(after) = fstat_fd(fd) {
                        self.refresh_host_key(of_nodeid, &after);
                    }
                    return Ok(());
                }
                if mode == (LINUX_FALLOC_FL_PUNCH_HOLE | LINUX_FALLOC_FL_KEEP_SIZE) {
                    let st = fstat_fd(fd)?;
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
                            let n = unsafe {
                                libc::pwrite(fd, ZERO_CHUNK.as_ptr().cast(), step, pos as libc::off_t)
                            };
                            if n < 0 {
                                return Err(macos_to_linux_errno(
                                    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO),
                                ));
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
                        if unsafe { libc::fcntl(fd, libc::F_PUNCHHOLE, &mut arg) } != 0 {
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
                    if let Ok(after) = fstat_fd(fd) {
                        self.refresh_host_key(of_nodeid, &after);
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
                let fd = self.open_files.get(&fh).ok_or(LINUX_EBADF)?.fd.as_raw_fd();
                let pos = unsafe { libc::lseek(fd, offset as libc::off_t, mac_whence) };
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
                let rc = match self.xattr_target(nodeid)? {
                    XattrTarget::Fd(fd, _owned) => unsafe {
                        libc::fsetxattr(fd, name_cs.as_ptr(), val.as_ptr().cast(), val.len(), 0, opts)
                    },
                    XattrTarget::ConfinedPath(path) => {
                        let path_cs = cstr_path(&path)?;
                        unsafe {
                            libc::setxattr(
                                path_cs.as_ptr(),
                                name_cs.as_ptr(),
                                val.as_ptr().cast(),
                                val.len(),
                                0,
                                opts | libc::XATTR_NOFOLLOW,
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
                let target = self.xattr_target(nodeid)?;
                if size == 0 {
                    let n = match &target {
                        XattrTarget::Fd(fd, _) => unsafe {
                            libc::fgetxattr(*fd, name_cs.as_ptr(), std::ptr::null_mut(), 0, 0, 0)
                        },
                        XattrTarget::ConfinedPath(path) => {
                            let path_cs = cstr_path(path)?;
                            unsafe {
                                libc::getxattr(
                                    path_cs.as_ptr(),
                                    name_cs.as_ptr(),
                                    std::ptr::null_mut(),
                                    0,
                                    0,
                                    libc::XATTR_NOFOLLOW,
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
                    XattrTarget::Fd(fd, _) => unsafe {
                        libc::fgetxattr(*fd, name_cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), 0, 0)
                    },
                    XattrTarget::ConfinedPath(path) => {
                        let path_cs = cstr_path(path)?;
                        unsafe {
                            libc::getxattr(
                                path_cs.as_ptr(),
                                name_cs.as_ptr(),
                                buf.as_mut_ptr().cast(),
                                buf.len(),
                                0,
                                libc::XATTR_NOFOLLOW,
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
                let target = self.xattr_target(nodeid)?;
                if size == 0 {
                    let n = match &target {
                        XattrTarget::Fd(fd, _) => unsafe {
                            libc::flistxattr(*fd, std::ptr::null_mut(), 0, 0)
                        },
                        XattrTarget::ConfinedPath(path) => {
                            let path_cs = cstr_path(path)?;
                            unsafe {
                                libc::listxattr(path_cs.as_ptr(), std::ptr::null_mut(), 0, libc::XATTR_NOFOLLOW)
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
                    XattrTarget::Fd(fd, _) => unsafe {
                        libc::flistxattr(*fd, buf.as_mut_ptr().cast(), buf.len(), 0)
                    },
                    XattrTarget::ConfinedPath(path) => {
                        let path_cs = cstr_path(path)?;
                        unsafe {
                            libc::listxattr(path_cs.as_ptr(), buf.as_mut_ptr().cast(), buf.len(), libc::XATTR_NOFOLLOW)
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
                let rc = match self.xattr_target(nodeid)? {
                    XattrTarget::Fd(fd, _owned) => unsafe {
                        libc::fremovexattr(fd, name_cs.as_ptr(), 0)
                    },
                    XattrTarget::ConfinedPath(path) => {
                        let path_cs = cstr_path(&path)?;
                        unsafe {
                            libc::removexattr(path_cs.as_ptr(), name_cs.as_ptr(), libc::XATTR_NOFOLLOW)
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

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        if queue_idx > 1 {
            return false;
        }
        let mut signaled = false;
        while let Some(head) = q.pop_avail(mem) {
            let chain = q.collect_chain(mem, head);
            let mut in_buf = Vec::new();
            let mut out_descs = Vec::new();
            for d in chain {
                if d.flags & VRING_DESC_F_WRITE != 0 {
                    out_descs.push(d);
                } else if d.len > 0 {
                    let start = in_buf.len();
                    in_buf.resize(start + d.len as usize, 0);
                    if mem.read_bytes(d.addr, &mut in_buf[start..]).is_err() {
                        in_buf.truncate(start);
                    }
                }
            }

            let mut written = 0u32;
            if let Some(reply) = self.handle_fuse(&in_buf) {
                let mut off = 0usize;
                for d in out_descs {
                    if off >= reply.len() {
                        break;
                    }
                    let cap = (d.len as usize).min(reply.len() - off);
                    if mem.write_bytes(d.addr, &reply[off..off + cap]).is_ok() {
                        off += cap;
                        written = written.saturating_add(cap as u32);
                    }
                }
            }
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
        let mut fs = VirtioFs::new(Share { tag: "kiri-mac".to_owned(), dirs: vec![ShareDir { name: "proj".to_owned(), dir: dir.clone() }] });
        let mut ask = |opcode, nodeid, uid: u32, gid: u32, body: &[u8]| {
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

        let mut fs = VirtioFs::new(Share {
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

        let mut fs = VirtioFs::new(Share {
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

        let mut fs = VirtioFs::new(Share {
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

        let mut fs = VirtioFs::new(Share {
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

        let mut fs = VirtioFs::new(Share {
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
        fs.open_files.insert(bad_fh, OpenFile { fd: pipe_r, nodeid: proj_ino, writable: false });
        let rep = fs.handle_fuse(&make_hdr(FUSE_FSYNC, 2, proj_ino, &bad_fh.to_le_bytes())).unwrap();
        assert_ne!(
            i32::from_le_bytes(rep[4..8].try_into().unwrap()),
            0,
            "FUSE_FSYNC must propagate fsync() failure"
        );
        fs.open_files.remove(&bad_fh);
        // FUSE_FSYNC on unknown fh must return -EBADF.
        let rep = fs.handle_fuse(&make_hdr(FUSE_FSYNC, 3, proj_ino, &bad_fh.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EBADF);
        // FUSE_FSYNCDIR on unknown fh must return -EBADF.
        let rep = fs.handle_fuse(&make_hdr(FUSE_FSYNCDIR, 300, proj_ino, &bad_fh.to_le_bytes())).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), -LINUX_EBADF);

        // 2. O_APPEND + FUSE_WRITE at offset 0 must honor explicit offset (not force append on Darwin).
        std::fs::write(dir.join("app.txt"), b"0123456789").unwrap();
        let rep = fs.handle_fuse(&make_hdr(FUSE_LOOKUP, 4, proj_ino, b"app.txt\0")).unwrap();
        let app_ino = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let open_flags = (2u32 | LINUX_O_APPEND).to_le_bytes();
        let mut obody = [0u8; 8];
        obody[0..4].copy_from_slice(&open_flags);
        let rep = fs.handle_fuse(&make_hdr(FUSE_OPEN, 5, app_ino, &obody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        let afh = u64::from_le_bytes(rep[16..24].try_into().unwrap());
        let mut wbody = Vec::new();
        wbody.extend_from_slice(&afh.to_le_bytes());
        wbody.extend_from_slice(&0u64.to_le_bytes()); // explicit offset 0
        wbody.extend_from_slice(&3u32.to_le_bytes());
        wbody.extend_from_slice(&[0u8; 20]);
        wbody.extend_from_slice(b"ABC");
        let rep = fs.handle_fuse(&make_hdr(FUSE_WRITE, 6, app_ino, &wbody)).unwrap();
        assert_eq!(i32::from_le_bytes(rep[4..8].try_into().unwrap()), 0);
        assert_eq!(std::fs::read(dir.join("app.txt")).unwrap(), b"ABC3456789");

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
        let mut capped = VirtioFs::new(Share {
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
        assert_eq!(std::fs::read(dir.join("app.txt")).unwrap(), b"ABC3456789");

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

        let mut fs = VirtioFs::new(Share {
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
}
