//! Changes made on the Mac to bind-mounted files, sent into the VM as
//! inotify events.
//!
//! The VM sees the Mac's files over virtiofs, and Apple's virtiofs server
//! tells the guest nothing when a file changes on the Mac: a file watcher in
//! a container (Vite, webpack, nodemon, `cargo watch`) never heard of a save
//! made in an editor on the Mac. Reads were always fresh; only the event was
//! missing.
//!
//! This watches the bind sources of running containers with FSEvents and
//! sends each change to the guest agent as `OP\tPATH` (`Msg::FsEvents`),
//! which raises the inotify event Linux would for a change made in the VM
//! (crates/kiri-init/src/linux/fsnotify.rs, and the guest kernel's
//! /proc/kiri-fsnotify). Nothing is written to the files.
//!
//! A change a container makes itself reaches the Mac too, and comes back as
//! a second event: watchers see it twice, which they take as one change.

use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use super::engine::Engine;

/// How often the set of bind sources is looked at again.
const RESCAN: Duration = Duration::from_secs(1);
/// Keep watching a bind source across back-to-back `docker run --rm -v` gaps
/// longer than virtiofs's 1 s dentry cache timeout (#399).
const KEEP_RECENT: Duration = Duration::from_secs(3);
/// FSEvents' latency: changes within it arrive together.
const LATENCY: f64 = 0.05;
/// At most this many lines per message to the guest.
const BATCH: usize = 512;
/// How often to renew the guest's FSEvents-backed bind-mount cache lease
/// (guest kernel lease lasts 15 s; renewing every 5 s leaves wide headroom).
const LEASE_RENEW: Duration = Duration::from_secs(5);
/// Guest kernel FSEvents cache lease duration (`KIRI_FSEVENTS_LEASE_SECS`).
const LEASE_TTL: Duration = Duration::from_secs(15);
const LEASE_LINE: &str = "L\t/mnt/mac";
const EXPIRE_LINE: &str = "E\t/mnt/mac";

/// Set `KIRI_NO_BIND_CACHE=1` to keep Apple's 1 s virtiofs TTL and per-open
/// GETATTR even while FSEvents watches are active.
fn bind_cache_enabled() -> bool {
    std::env::var_os("KIRI_NO_BIND_CACHE").is_none_or(|v| v.is_empty() || v == "0")
}

static WAKE: OnceLock<Mutex<Option<Sender<Vec<(String, u32)>>>>> = OnceLock::new();
/// Active host paths currently covered by a live FSEvents stream, so container
/// start can synchronously expire `/mnt/mac` before spawning a process whose
/// bind source is not yet watched (#1441).
static ACTIVE_ROOTS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
/// Serializes guest lease control (`E\t/mnt/mac` vs `L\t/mnt/mac`) and
/// start-time expiry state between `prepare_start` and `kiri-watch` so the
/// sequence counter and failure flag can never be observed out of sync.
#[derive(Default)]
struct StartExpireState {
    seq: u64,
    failed: bool,
}
/// FSEvents can invalidate the cached mount table or a live watch root.
/// Track exact changed paths and a monotonic generation so retiring-root
/// deletions do not evict unrelated warm caches and renewals cannot race.
const RECHECK_LOCALITY: u8 = 1;
const REBUILD_STREAM: u8 = 2;
const REFRESH_MOUNTS: u8 = 4;
const RECHECK_ALL: u8 = 8;
const ROOT_TOPOLOGY_EVENTS: u32 = flag::CREATED | flag::REMOVED | flag::RENAMED | flag::MOUNT | flag::UNMOUNT;

#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct PendingWatchChanges {
    force_mount_read: bool,
    recheck_all_mounts: bool,
    recheck_paths: Vec<String>,
    rebuild_all: bool,
    rebuild_paths: Vec<String>,
}

static WATCH_STATE: OnceLock<Mutex<PendingWatchChanges>> = OnceLock::new();
static WATCH_CHANGE_GEN: AtomicU64 = AtomicU64::new(0);

fn watch_state() -> &'static Mutex<PendingWatchChanges> {
    WATCH_STATE.get_or_init(|| Mutex::new(PendingWatchChanges::default()))
}

fn watch_changes_for(flags: u32, affects_rebuild_root: bool, affects_file_root: bool) -> u8 {
    let mut changes = 0;
    if flags & flag::ROOT_CHANGED != 0 || affects_rebuild_root {
        changes |= RECHECK_LOCALITY | REBUILD_STREAM;
    } else if affects_file_root {
        changes |= RECHECK_LOCALITY;
    }
    if flags & (flag::MOUNT | flag::UNMOUNT) != 0 {
        changes |= REFRESH_MOUNTS;
    }
    if flags & flag::LOST != 0 {
        changes |= REFRESH_MOUNTS | RECHECK_ALL;
    }
    changes
}

fn record_watch_changes(changes: u8, path: &str, matched_specific_root: bool) {
    if changes == 0 {
        return;
    }
    let mut guard = watch_state().lock().unwrap_or_else(|e| e.into_inner());
    if changes & REFRESH_MOUNTS != 0 {
        guard.force_mount_read = true;
    }
    if changes & RECHECK_ALL != 0 {
        guard.recheck_all_mounts = true;
    }
    if changes & RECHECK_LOCALITY != 0 {
        if matched_specific_root && !path.is_empty() {
            if !guard.recheck_paths.iter().any(|p| p == path) {
                guard.recheck_paths.push(path.to_owned());
            }
        } else {
            guard.recheck_all_mounts = true;
        }
    }
    if changes & REBUILD_STREAM != 0 {
        if matched_specific_root && !path.is_empty() {
            if !guard.rebuild_paths.iter().any(|p| p == path) {
                guard.rebuild_paths.push(path.to_owned());
            }
        } else {
            guard.rebuild_all = true;
        }
    }
    WATCH_CHANGE_GEN.fetch_add(1, Ordering::Release);
}

fn take_watch_changes() -> (PendingWatchChanges, u64) {
    let mut guard = watch_state().lock().unwrap_or_else(|e| e.into_inner());
    let pending = std::mem::take(&mut *guard);
    let watch_gen = WATCH_CHANGE_GEN.load(Ordering::Acquire);
    (pending, watch_gen)
}

/// True when `path` is equal to or an ancestor of `root` using `root`'s case
/// sensitivity rule.
fn path_affects_root(path: &str, root: &Root) -> bool {
    let p = trimmed(path);
    spell(&root.path, p, root.sensitive).is_some()
}

/// Filters `pending.rebuild_paths` against currently live bind roots so
/// deleting a retiring root (`KEEP_RECENT`) never triggers a global lease
/// expiry or stream rebuild for unrelated live mounts (#1043).
fn rebuild_needed_for_live_roots(pending: &PendingWatchChanges, roots: &[Root], live_roots: &[String]) -> bool {
    if pending.rebuild_all {
        return !live_roots.is_empty();
    }
    pending.rebuild_paths.iter().any(|p| {
        roots
            .iter()
            .filter(|r| live_roots.binary_search(&r.path).is_ok())
            .any(|r| path_affects_root(p, r))
    })
}

/// Returns true when pending FSEvents changes definitely invalidate a live
/// root's stream or lost events (`recheck_all_mounts` / `rebuild_all` / a
/// live root in `rebuild_paths`), used to decide whether a mid-send lease
/// grant needs immediate revocation without causing false expires for
/// retiring roots, unrelated mounts, or atomic file saves.
fn pending_watch_invalidates_live(roots: &[Root], live_roots: &[String]) -> bool {
    let guard = watch_state().lock().unwrap_or_else(|e| e.into_inner());
    guard.recheck_all_mounts || rebuild_needed_for_live_roots(&guard, roots, live_roots)
}

static LEASE_LOCK: OnceLock<Mutex<StartExpireState>> = OnceLock::new();

fn lease_lock() -> &'static Mutex<StartExpireState> {
    LEASE_LOCK.get_or_init(|| Mutex::new(StartExpireState::default()))
}

fn set_active_roots(paths: Vec<String>) {
    if let Ok(mut guard) = ACTIVE_ROOTS.get_or_init(|| Mutex::new(Vec::new())).lock() {
        *guard = paths;
    }
}

fn is_under_root(path: &str, root: &str) -> bool {
    let p = path.trim_end_matches('/');
    let r = root.trim_end_matches('/');
    if r.is_empty() {
        return p.starts_with('/');
    }
    p == r || p.strip_prefix(r).is_some_and(|rest| rest.starts_with('/'))
}

fn needs_start_expire(mounts: &[String], watched_container: bool, active: &[String]) -> bool {
    let mut has_mac = false;
    for m in mounts {
        let Some(src) = m.split('\t').next().and_then(crate::guest::mac_host_path) else {
            continue;
        };
        has_mac = true;
        if !watched_container || !active.iter().any(|r| is_under_root(&src, r)) {
            return true;
        }
    }
    let _ = has_mac;
    false
}

/// Synchronously revokes `/mnt/mac`'s 15 s cache lease before a container's
/// process starts whenever any of its Mac bind mounts is not currently covered
/// by an active FSEvents watch (including unwatched containers like `kiri-k8s`
/// or a newly added/re-mounted bind root), then wakes `kiri-watch` (#1441).
pub fn prepare_start(vm: &super::vmlink::VmLink, mounts: &[String], watched_container: bool) {
    let mut lease = lease_lock().lock().unwrap_or_else(|e| e.into_inner());
    let active = ACTIVE_ROOTS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    if needs_start_expire(mounts, watched_container, &active) {
        lease.failed = vm.fs_events(&[EXPIRE_LINE.to_owned()]).is_err();
        lease.seq = lease.seq.wrapping_add(1);
        drop(lease);
        notify();
    }
}

/// Wakes `kiri-watch` immediately when a container with Mac bind mounts starts,
/// so short-lived `docker run --rm -v` containers begin watching right away.
pub fn notify() {
    if let Some(lock) = WAKE.get()
        && let Ok(guard) = lock.lock()
        && let Some(tx) = guard.as_ref()
    {
        let _ = tx.send(Vec::new());
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VolumeLocality {
    Local,
    Missing,
    RemoteOrError,
}

/// Normalizes macOS's standard top-level system symlinks (`/var`, `/tmp`,
/// `/etc` -> `/private/...`) so canonical-path checks still accept paths
/// rooted there while rejecting any user or ancestor symlink swap.
fn normalize_macos_system_prefix(path: &str) -> String {
    let trimmed_path = trimmed(path);
    for prefix in ["/var", "/tmp", "/etc"] {
        if trimmed_path == prefix {
            return format!("/private{prefix}");
        }
        if let Some(rest) = trimmed_path.strip_prefix(prefix)
            && rest.starts_with('/')
        {
            return format!("/private{prefix}{rest}");
        }
    }
    trimmed_path.to_owned()
}

/// True when `path` resolves directly to itself without traversing a symlink
/// (aside from macOS's built-in `/var`, `/tmp`, `/etc` -> `/private/...`
/// system links). A bind root reached through a symlink cannot safely hold a
/// long FSEvents lease because retargeting the symlink emits no FSEvents on
/// the original path and does not change the mount table.
fn path_has_no_symlink(path: &str, sensitive: bool) -> bool {
    let Ok(canon) = std::fs::canonicalize(path) else { return false };
    let Some(canon_s) = canon.to_str() else { return false };
    let expected = normalize_macos_system_prefix(path);
    let actual = trimmed(canon_s);
    if sensitive { actual == expected } else { actual.eq_ignore_ascii_case(&expected) }
}

/// Probes whether `path` sits on a local macOS filesystem (`MNT_LOCAL`) without
/// symlink indirection, distinguishing a deleted path (`ENOENT`/`ENOTDIR`) from
/// a network volume (SMB, NFS, WebDAV), FUSE mount, symlink, or statfs failure.
fn probe_local_volume(path: &str) -> VolumeLocality {
    let Ok(cpath) = std::ffi::CString::new(path) else { return VolumeLocality::RemoteOrError };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `cpath` is NUL-terminated and `st` is valid writable storage.
    if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } != 0 {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR) => VolumeLocality::Missing,
            _ => VolumeLocality::RemoteOrError,
        };
    }
    let fs_type_name: String = st
        .f_fstypename
        .iter()
        .take_while(|&&ch| ch != 0)
        .map(|&ch| ch as u8 as char)
        .collect();
    if (st.f_flags & libc::MNT_LOCAL as u32) != 0
        && !is_remote_or_fuse_fs(&fs_type_name)
        && path_has_no_symlink(path, case_sensitive(path))
    {
        VolumeLocality::Local
    } else {
        VolumeLocality::RemoteOrError
    }
}

fn is_remote_or_fuse_fs(fs_type_name: &str) -> bool {
    let lower = fs_type_name.to_ascii_lowercase();
    matches!(lower.as_str(), "smbfs" | "nfs" | "webdav" | "afpfs" | "cifs")
        || lower.contains("fuse")
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Debug)]
struct MountIdentity {
    target: String,
    source: Vec<u8>,
    id: [i32; 2],
    fs_type: u32,
    fs_type_name: String,
    local: bool,
}

impl MountIdentity {
    fn is_effective_local(&self) -> bool {
        self.local && !is_remote_or_fuse_fs(&self.fs_type_name)
    }
}

fn mount_layout() -> Option<Vec<MountIdentity>> {
    // MNT_NOWAIT returns the kernel's cached mount table. In particular it
    // does not resolve a path or refresh filesystem statistics on a sleeping
    // device. Extra room handles mounts added between the two calls.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return None;
    }
    let slots = usize::try_from(count).ok()?.checked_add(8)?;
    let bytes = libc::c_int::try_from(slots.checked_mul(std::mem::size_of::<libc::statfs>())?).ok()?;
    let mut buffer = Vec::<libc::statfs>::with_capacity(slots);
    // SAFETY: buffer has room for `slots` records, and getfsstat initializes
    // the records it returns on success.
    let used = unsafe { libc::getfsstat(buffer.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    let used = usize::try_from(used).ok()?;
    if used == 0 || used >= slots {
        return None;
    }
    // SAFETY: only the records initialized by getfsstat are exposed.
    unsafe { buffer.set_len(used) };
    let raw_bytes = |chars: &[c_char]| -> Vec<u8> { chars.iter().take_while(|&&ch| ch != 0).map(|&ch| ch as u8).collect() };
    let mut layout: Vec<_> = buffer
        .iter()
        .map(|entry| MountIdentity {
            target: String::from_utf8_lossy(&raw_bytes(&entry.f_mntonname)).into_owned(),
            source: raw_bytes(&entry.f_mntfromname),
            // SAFETY: Darwin's fsid_t is a C struct containing two i32s.
            // Include the ID so reusing a mount path or device name alone
            // cannot preserve a previous lease.
            id: unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(entry.f_fsid) },
            fs_type: entry.f_type,
            fs_type_name: String::from_utf8_lossy(&raw_bytes(&entry.f_fstypename)).into_owned(),
            local: entry.f_flags & libc::MNT_LOCAL as u32 != 0,
        })
        .collect();
    layout.sort_unstable();
    Some(layout)
}

#[derive(Debug, PartialEq, Eq)]
struct MountUpdate {
    usable: bool,
    full_recheck: bool,
    changed_targets: Vec<String>,
}

/// True when mount point `target` is an ancestor of, equal to, or a descendant
/// submount beneath `root` (matching at path component boundaries).
fn mount_affects_root(target: &str, root: &str, sensitive: bool) -> bool {
    let t = trimmed(target);
    let r = trimmed(root);
    if t == "/" {
        return r.starts_with('/');
    }
    spell(r, t, sensitive).is_some() || spell(t, r, sensitive).is_some()
}

fn diff_mount_targets(old: &[MountIdentity], next: &[MountIdentity]) -> Vec<String> {
    let mut targets = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < old.len() && j < next.len() {
        match old[i].cmp(&next[j]) {
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => {
                targets.push(old[i].target.clone());
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                targets.push(next[j].target.clone());
                j += 1;
            }
        }
    }
    while i < old.len() {
        targets.push(old[i].target.clone());
        i += 1;
    }
    while j < next.len() {
        targets.push(next[j].target.clone());
        j += 1;
    }
    targets.sort();
    targets.dedup();
    targets
}

#[derive(Default)]
struct MountLayout {
    entries: Option<Vec<MountIdentity>>,
    checked: Option<Instant>,
}

impl MountLayout {
    /// Returns whether the mount table is usable, whether all roots need a
    /// full recheck (initial load or recovery from unavailable table), and
    /// which specific mount targets changed so unrelated sleeping volumes are
    /// never probed.
    fn update(&mut self, now: Instant, force_check: bool, read: impl FnOnce() -> Option<Vec<MountIdentity>>) -> MountUpdate {
        if !force_check && self.checked.is_some_and(|last| now.saturating_duration_since(last) < RESCAN) {
            return MountUpdate { usable: self.entries.is_some(), full_recheck: false, changed_targets: Vec::new() };
        }
        self.checked = Some(now);
        let Some(next) = read() else {
            self.entries = None;
            return MountUpdate { usable: false, full_recheck: false, changed_targets: Vec::new() };
        };
        let update = match &self.entries {
            None => MountUpdate { usable: true, full_recheck: true, changed_targets: Vec::new() },
            Some(old) => MountUpdate { usable: true, full_recheck: false, changed_targets: diff_mount_targets(old, &next) },
        };
        self.entries = Some(next);
        update
    }

    /// True when any non-local (or FUSE) mount target sits at or beneath `root`.
    fn has_remote_submount(&self, root: &str, sensitive: bool) -> bool {
        let Some(entries) = &self.entries else { return true };
        let r = trimmed(root);
        entries.iter().any(|entry| {
            !entry.is_effective_local()
                && (r == "/" || spell(trimmed(&entry.target), r, sensitive).is_some())
        })
    }
}

/// Returns true when `path` sits on a local macOS filesystem (`MNT_LOCAL`),
/// where FSEvents observes all changes. Network volumes (SMB, NFS, WebDAV) can
/// change from other hosts without FSEvents notifications and must stay on
/// Apple's 1 s TTL instead of the 15 s lease.
#[cfg(test)]
fn is_local_volume(path: &str) -> bool {
    probe_local_volume(path) == VolumeLocality::Local
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LeaseAction {
    /// Leave the guest lease untouched.
    None,
    /// Renew the 15 s guest lease without bumping `fc->epoch`.
    Renew,
    /// Bump `fc->epoch` and clear the lease, then grant a fresh 15 s lease.
    ExpireAndRenew,
    /// Bump `fc->epoch` and clear the lease.
    ExpireOnly,
}

fn roots_covered_by(new_roots: &[Root], old_roots: &[Root]) -> bool {
    !new_roots.is_empty()
        && new_roots
            .iter()
            .all(|r| old_roots.iter().any(|o| o.local && is_under_root(&r.path, &o.path)))
}

fn decide_lease_action(
    lease_ok: bool,
    had_live_lease: bool,
    had_any_lease: bool,
    renew_due: bool,
    roots_changed: bool,
    continuous_coverage: bool,
) -> LeaseAction {
    if lease_ok {
        if !had_live_lease || (roots_changed && !continuous_coverage) {
            LeaseAction::ExpireAndRenew
        } else if renew_due {
            LeaseAction::Renew
        } else {
            LeaseAction::None
        }
    } else if had_any_lease || roots_changed {
        LeaseAction::ExpireOnly
    } else {
        LeaseAction::None
    }
}

fn format_guest_batch(first: Vec<(String, u32)>, rx: &Receiver<Vec<(String, u32)>>, roots: &[Root], known: &mut Known, lease_ok: bool) -> (Vec<String>, bool) {
    let (mut lines, lost) = lines_with_lost(first, rx, roots, known);
    if lost && lease_ok {
        lines.insert(0, EXPIRE_LINE.to_owned());
        lines.push(LEASE_LINE.to_owned());
    } else if lost {
        lines.insert(0, EXPIRE_LINE.to_owned());
    }
    (lines, lost)
}

pub fn start(engine: Weak<Engine>) {
    let _ = std::thread::Builder::new().name("kiri-watch".into()).spawn(move || run(engine));
}

fn active_sources(now: Vec<String>, recent: &mut HashMap<String, Instant>, at: Instant) -> Vec<String> {
    recent.retain(|_, seen| at.saturating_duration_since(*seen) < KEEP_RECENT);
    for p in &now {
        recent.insert(p.clone(), at);
    }
    let mut all: Vec<String> = now;
    for p in recent.keys() {
        if !all.contains(p) {
            all.push(p.clone());
        }
    }
    all.sort();
    all
}

/// Reconciles retiring roots against `ACTIVE_ROOTS` before tearing down the
/// stream: shrinks `ACTIVE_ROOTS` to the kept subset, re-reads live sources so
/// a concurrent container start on a retiring root either appears in `now` or
/// sees itself uncovered in `prepare_start`, and restores `ACTIVE_ROOTS` if the
/// retiring root became live again.
fn reconcile_retiring_roots(
    roots: &[Root],
    has_stream: bool,
    recent: &mut HashMap<String, Instant>,
    at: Instant,
    mut now: Vec<String>,
    mut reread_live: impl FnMut() -> Vec<String>,
) -> Vec<String> {
    if has_stream && roots.iter().any(|r| !now.iter().any(|p| p == &r.path)) {
        let kept: Vec<String> = roots
            .iter()
            .filter(|r| now.iter().any(|p| p == &r.path))
            .map(|r| r.path.clone())
            .collect();
        set_active_roots(kept);
        now = active_sources(reread_live(), recent, at);
        if roots.iter().map(|r| &r.path).eq(now.iter()) {
            set_active_roots(roots.iter().map(|r| r.path.clone()).collect());
        }
    }
    now
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LeaseSendOutcome {
    /// Snapshot became stale before or during send (revocation sent if needed).
    Stale,
    /// Pending watch change arrived before (`sent: false`) or during
    /// (`sent: true`) a lease grant, without requiring immediate revocation.
    /// Caller re-inspects immediately and only updates `lease_sent_at` when
    /// `sent` is true.
    Deferred { sent: bool },
    /// Lease was granted or renewed cleanly and remained current after send.
    SentLease,
    /// Lease was revoked cleanly.
    SentExpire,
    /// Revocation failed to send; caller must retry expiration before granting.
    FailedExpire,
    /// Nothing was sent (`LeaseAction::None`) or a lease grant failed to send.
    NoOp,
}

/// Applies a [`LeaseSendOutcome`] to the watcher loop's lease tracking state,
/// returning `true` when the loop should immediately re-check pending watch
/// changes (`continue`) without waiting on `rx.recv_timeout`.
fn apply_lease_outcome(
    action: LeaseAction,
    outcome: LeaseSendOutcome,
    now: Instant,
    lease_sent_at: &mut Option<Instant>,
    expire_pending: &mut bool,
    bump_owed: &mut bool,
) -> bool {
    match outcome {
        LeaseSendOutcome::Stale => {
            *lease_sent_at = None;
            *bump_owed = false;
            true
        }
        LeaseSendOutcome::Deferred { sent } => {
            if sent {
                *lease_sent_at = Some(now);
                *bump_owed = false;
            } else if action == LeaseAction::ExpireAndRenew {
                *bump_owed = true;
            }
            true
        }
        LeaseSendOutcome::SentLease => {
            *lease_sent_at = Some(now);
            *bump_owed = false;
            false
        }
        LeaseSendOutcome::SentExpire => {
            *lease_sent_at = None;
            *bump_owed = false;
            false
        }
        LeaseSendOutcome::FailedExpire => {
            *expire_pending = true;
            false
        }
        LeaseSendOutcome::NoOp => false,
    }
}

/// Sends a lease control action while serialized with `prepare_start` under
/// `LEASE_LOCK`, verifying both `StartExpireState.seq` and `WATCH_CHANGE_GEN`
/// before AND after transmission so an invalidation arriving mid-send is
/// immediately revoked while unrelated events (retiring roots, unrelated
/// mounts, atomic file saves) defer renewal without false cache expiry.
fn send_lease_action_serialized(
    action: LeaseAction,
    seen_start_expire: u64,
    seen_watch_gen: u64,
    mut mid_send_invalidates: impl FnMut() -> bool,
    mut send: impl FnMut(&[String]) -> std::io::Result<()>,
) -> LeaseSendOutcome {
    let lease = lease_lock().lock().unwrap_or_else(|e| e.into_inner());
    if lease.seq != seen_start_expire {
        return LeaseSendOutcome::Stale;
    }
    let grant = matches!(action, LeaseAction::Renew | LeaseAction::ExpireAndRenew);
    if grant && WATCH_CHANGE_GEN.load(Ordering::Acquire) != seen_watch_gen {
        return LeaseSendOutcome::Deferred { sent: false };
    }
    match action {
        LeaseAction::ExpireAndRenew => {
            let batch = [EXPIRE_LINE.to_owned(), LEASE_LINE.to_owned()];
            if send(&batch).is_err() {
                return LeaseSendOutcome::NoOp;
            }
            if WATCH_CHANGE_GEN.load(Ordering::Acquire) != seen_watch_gen {
                if mid_send_invalidates() {
                    return if send(&[EXPIRE_LINE.to_owned()]).is_ok() {
                        LeaseSendOutcome::Stale
                    } else {
                        LeaseSendOutcome::FailedExpire
                    };
                }
                return LeaseSendOutcome::Deferred { sent: true };
            }
            LeaseSendOutcome::SentLease
        }
        LeaseAction::Renew => {
            let batch = [LEASE_LINE.to_owned()];
            if send(&batch).is_err() {
                return LeaseSendOutcome::NoOp;
            }
            if WATCH_CHANGE_GEN.load(Ordering::Acquire) != seen_watch_gen {
                if mid_send_invalidates() {
                    return if send(&[EXPIRE_LINE.to_owned()]).is_ok() {
                        LeaseSendOutcome::Stale
                    } else {
                        LeaseSendOutcome::FailedExpire
                    };
                }
                return LeaseSendOutcome::Deferred { sent: true };
            }
            LeaseSendOutcome::SentLease
        }
        LeaseAction::ExpireOnly => {
            let batch = [EXPIRE_LINE.to_owned()];
            if send(&batch).is_ok() {
                LeaseSendOutcome::SentExpire
            } else {
                LeaseSendOutcome::FailedExpire
            }
        }
        LeaseAction::None => LeaseSendOutcome::NoOp,
    }
}

fn expire_live_lease(
    engine: &Engine,
    sent_at: &mut Option<Instant>,
    expire_pending: &mut bool,
    seen_start_expire: u64,
    seen_watch_gen: u64,
) {
    if sent_at.is_none() && !*expire_pending {
        return;
    }
    if let Some(vm) = engine.awake_link() {
        match send_lease_action_serialized(LeaseAction::ExpireOnly, seen_start_expire, seen_watch_gen, || true, |batch| vm.fs_events(batch)) {
            LeaseSendOutcome::SentExpire => {
                *sent_at = None;
                *expire_pending = false;
            }
            LeaseSendOutcome::FailedExpire => {
                *expire_pending = true;
            }
            LeaseSendOutcome::Stale => {
                *sent_at = None;
            }
            LeaseSendOutcome::SentLease | LeaseSendOutcome::Deferred { .. } | LeaseSendOutcome::NoOp => {
                *sent_at = None;
                *expire_pending = false;
            }
        }
    } else {
        *sent_at = None;
        *expire_pending = false;
    }
}

fn run(engine: Weak<Engine>) {
    let (tx, rx) = channel::<Vec<(String, u32)>>();
    if let Ok(mut slot) = WAKE.get_or_init(|| Mutex::new(None)).lock() {
        *slot = Some(tx.clone());
    }
    let mut stream: Option<Stream> = None;
    let mut stream_retry_at: Option<Instant> = None;
    let mut roots: Vec<Root> = Vec::new();
    let mut recent: HashMap<String, Instant> = HashMap::new();
    let mut known = Known::new();
    let mut lease_sent_at: Option<Instant> = None;
    let mut expire_pending = false;
    let mut bump_owed = false;
    let mut seen_start_expire = lease_lock().lock().unwrap_or_else(|e| e.into_inner()).seq;
    let mut mounts = MountLayout::default();
    loop {
        let Some(e) = engine.upgrade() else { return };
        {
            let mut lease = lease_lock().lock().unwrap_or_else(|e| e.into_inner());
            if lease.seq != seen_start_expire {
                lease_sent_at = None;
                expire_pending = std::mem::take(&mut lease.failed);
                bump_owed = false;
                seen_start_expire = lease.seq;
            }
        }
        let now_at = Instant::now();
        let live_now = e.mac_bind_sources();
        let now = active_sources(live_now, &mut recent, now_at);
        let now = reconcile_retiring_roots(&roots, stream.is_some(), &mut recent, now_at, now, || e.mac_bind_sources());
        let live_roots = e.mac_bind_sources();
        let cache_on = bind_cache_enabled();
        let unwatched = e.has_unwatched_mac_binds();
        let (pending_watch, seen_watch_gen) = take_watch_changes();
        let reopen = rebuild_needed_for_live_roots(&pending_watch, &roots, &live_roots);
        if reopen {
            expire_live_lease(&e, &mut lease_sent_at, &mut expire_pending, seen_start_expire, seen_watch_gen);
        }
        let retry_stream = !now.is_empty() && stream.is_none() && stream_retry_at.is_none_or(|t| now_at >= t);
        let mut roots_changed = false;
        let mut continuous_coverage = false;
        if reopen || retry_stream || !roots.iter().map(|r| &r.path).eq(now.iter()) {
            roots_changed = true;
            let had_stream = stream.is_some();
            let last = stream.as_ref().map_or(0, |s| s.1.load(Ordering::Relaxed));
            // A source new to this stream has nothing from before now: the
            // resumed stream would replay its folder's whole history.
            let cur = current_event_id();
            let old_roots = roots;
            roots = now
                .into_iter()
                .map(|path| {
                    let is_retiring = live_roots.binary_search(&path).is_err();
                    if let Some(old) = old_roots.iter().find(|r| r.path == path) {
                        if !reopen {
                            return old.clone();
                        }
                        let mut fresh = Root::new(path, cur);
                        if probe_local_volume(&fresh.path) == VolumeLocality::Missing {
                            // Preserve `is_dir` while missing so recreating a
                            // deleted live directory still triggers a rebuild.
                            fresh.is_dir = old.is_dir;
                            // On a reopen caused by another live root, a
                            // deleted retiring root preserves its prior
                            // locality so it never drops the global lease
                            // during KEEP_RECENT.
                            if is_retiring && !fresh.local && old.local {
                                fresh.local = true;
                            }
                        }
                        fresh
                    } else {
                        Root::new(path, cur)
                    }
                })
                .collect();
            let since = if reopen { SINCE_NOW } else { since_for(last) };
            if since == SINCE_NOW {
                known = Known::new();
            }
            known.sync(&roots);
            // Start the replacement stream before flushing and stopping the
            // old one so kept roots have overlapped live coverage with no
            // blind gap during stream swap.
            let old_stream = stream.take();
            if !roots.is_empty() {
                let dirs = watch_dirs(&roots.iter().map(|r| r.path.clone()).collect::<Vec<_>>());
                stream = Stream::start(&dirs, roots.clone(), tx.clone(), since, cur)
                    .inspect_err(|err| crate::diag::warn!("could not watch bind mounts for changes", error = err))
                    .ok();
                stream_retry_at = if stream.is_none() { Some(now_at + RESCAN) } else { None };
            } else {
                stream_retry_at = None;
            }
            if let Some(old) = old_stream {
                if stream.is_some() {
                    old.flush_sync();
                }
                drop(old);
            }
            set_active_roots(if stream.is_some() { roots.iter().map(|r| r.path.clone()).collect() } else { Vec::new() });
            continuous_coverage = had_stream && since != SINCE_NOW && stream.is_some() && roots_covered_by(&roots, &old_roots);
        }
        let mut layout_ok = false;
        if cache_on && !roots.is_empty() {
            let force_mount_read = pending_watch.force_mount_read || pending_watch.recheck_all_mounts || reopen;
            let mount_update = mounts.update(now_at, force_mount_read, mount_layout);
            layout_ok = mount_update.usable;
            let mount_affected: Vec<usize> = if mount_update.usable {
                if mount_update.full_recheck || pending_watch.recheck_all_mounts {
                    (0..roots.len()).collect()
                } else if !mount_update.changed_targets.is_empty() {
                    roots
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| mount_update.changed_targets.iter().any(|t| mount_affects_root(t, &r.path, r.sensitive)))
                        .map(|(i, _)| i)
                        .collect()
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            if !mount_affected.is_empty() {
                // Only expire and re-probe when at least one live root is
                // affected by a mount change or lost-events recheck, avoiding
                // waking sleeping external drives on unrelated mounts.
                let affects_live = mount_affected.iter().any(|&i| live_roots.binary_search(&roots[i].path).is_ok());
                if affects_live {
                    expire_live_lease(&e, &mut lease_sent_at, &mut expire_pending, seen_start_expire, seen_watch_gen);
                }
                for &i in &mount_affected {
                    let is_retiring = live_roots.binary_search(&roots[i].path).is_err();
                    roots[i].refresh_local(is_retiring);
                }
                if affects_live {
                    roots_changed = true;
                    continuous_coverage = false;
                }
            }
            if !pending_watch.recheck_paths.is_empty() {
                // Scoped path rechecks (such as single-file replacements or
                // retiring-root deletions) only re-probe matching roots and
                // expire the live lease only when a live root's locality
                // actually changed (e.g. a file replaced with a symlink).
                let mut live_locality_changed = false;
                for (i, r) in roots.iter_mut().enumerate() {
                    if mount_affected.contains(&i) {
                        continue;
                    }
                    if !pending_watch.recheck_paths.iter().any(|p| path_affects_root(p, r)) {
                        continue;
                    }
                    let is_retiring = live_roots.binary_search(&r.path).is_err();
                    let was_local = r.local;
                    r.refresh_local(is_retiring);
                    if !is_retiring && r.local != was_local {
                        live_locality_changed = true;
                    }
                }
                if live_locality_changed {
                    expire_live_lease(&e, &mut lease_sent_at, &mut expire_pending, seen_start_expire, seen_watch_gen);
                    roots_changed = true;
                    continuous_coverage = false;
                }
            }
        }
        let all_local = !roots.is_empty()
            && roots.iter().all(|r| r.local && !mounts.has_remote_submount(&r.path, r.sensitive));
        let lease_ok = stream.is_some() && all_local && !unwatched && layout_ok;
        if let Some(vm) = e.awake_link() {
            if expire_pending {
                expire_live_lease(&e, &mut lease_sent_at, &mut expire_pending, seen_start_expire, seen_watch_gen);
            }
            if !expire_pending {
                let had_any_lease = lease_sent_at.is_some();
                let had_live_lease = lease_sent_at.is_some_and(|t| t.elapsed() < LEASE_TTL);
                let renew_due = lease_sent_at.is_none_or(|t| t.elapsed() >= LEASE_RENEW);
                let action = decide_lease_action(
                    lease_ok,
                    had_live_lease,
                    had_any_lease,
                    renew_due,
                    roots_changed || bump_owed,
                    continuous_coverage && !bump_owed,
                );
                let outcome = send_lease_action_serialized(
                    action,
                    seen_start_expire,
                    seen_watch_gen,
                    || pending_watch_invalidates_live(&roots, &live_roots),
                    |batch| vm.fs_events(batch),
                );
                if apply_lease_outcome(action, outcome, Instant::now(), &mut lease_sent_at, &mut expire_pending, &mut bump_owed) {
                    continue;
                }
            }
        } else {
            lease_sent_at = None;
            expire_pending = false;
            bump_owed = false;
        }
        drop(e);
        let first = match rx.recv_timeout(RESCAN) {
            Ok(events) => events,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // Never re-arm inline on lost events; send EXPIRE_LINE now and let the
        // next loop iteration revalidate mount topology and renew under LEASE_LOCK.
        let (lines, lost) = format_guest_batch(first, &rx, &roots, &mut known, false);
        if lines.is_empty() || stream.is_none() {
            continue;
        }
        let Some(e) = engine.upgrade() else { return };
        if let Some(vm) = e.awake_link() {
            let mut all_ok = true;
            for chunk in lines.chunks(BATCH) {
                if vm.fs_events(chunk).is_err() {
                    all_ok = false;
                }
            }
            if lost {
                if all_ok {
                    lease_sent_at = None;
                } else {
                    expire_pending = true;
                }
            }
        }
    }
}

/// The folders to give FSEvents: a bind-mounted folder itself, a bind-mounted
/// file's folder (FSEvents watches folders).
fn watch_dirs(roots: &[String]) -> Vec<String> {
    let mut dirs: Vec<String> = roots
        .iter()
        .map(|r| if std::path::Path::new(r).is_dir() { r.clone() } else { std::path::Path::new(r).parent().map_or_else(|| "/".to_owned(), |p| p.display().to_string()) })
        .collect();
    dirs.sort();
    dirs.dedup();
    dirs
}

/// This batch and whatever else is already waiting, as guest lines: each
/// path looked at once, however many times it changed. Also reports whether
/// FSEvents signalled lost events in this batch so the caller can bump the
/// guest dentry epoch.
fn lines_with_lost(first: Vec<(String, u32)>, rx: &Receiver<Vec<(String, u32)>>, roots: &[Root], known: &mut Known) -> (Vec<String>, bool) {
    let mut order = Vec::new();
    let mut flags: HashMap<String, u32> = HashMap::new();
    let mut rescan = Vec::new();
    let mut lost = false;
    for (path, f) in first.into_iter().chain(rx.try_iter().flatten()) {
        // FSEvents lost changes under `path`: look at the files themselves.
        if f & flag::LOST != 0 {
            lost = true;
            rescan.push(path.clone());
        }
        let Some(path) = under(&path, roots) else { continue };
        match flags.get_mut(&path) {
            Some(old) => *old |= f,
            None => {
                flags.insert(path.clone(), f);
                order.push(path);
            }
        }
    }
    for dir in rescan {
        for path in known.rescan(&dir, roots) {
            // Named by a rescan, not by FSEvents: nothing is known to have
            // happened to it.
            if !flags.contains_key(&path) {
                flags.insert(path.clone(), flag::LOST);
                order.push(path);
            }
        }
    }
    let mut out = Vec::new();
    for path in order {
        let guest = crate::guest::mac_guest_path(&path);
        for op in known.check(&path, flags[&path]) {
            out.push(format!("{op}\t{guest}"));
        }
    }
    (out, lost)
}

/// Where a new stream starts: after the last event the old one delivered,
/// or now if it delivered none.
fn since_for(last: u64) -> u64 {
    if last == 0 { SINCE_NOW } else { last }
}

/// A bind source being watched.
#[derive(Clone, Debug)]
struct Root {
    path: String,
    /// Its volume tells apart names that differ only by case. Looked at once
    /// here, not per event.
    sensitive: bool,
    /// Events at or below this id happened before the source was added.
    start_id: u64,
    /// True when the bind source was a directory at discovery time. Single-file
    /// binds are watched through their parent directory, so atomic rename saves
    /// on a file root do not break stream coverage.
    is_dir: bool,
    /// True once `statfs` has confirmed a local (`MNT_LOCAL`) volume without
    /// symlink indirection. Preserved across `ENOENT`/`ENOTDIR` so deleting an
    /// unrelated bind directory during its `KEEP_RECENT` window does not revoke
    /// the global lease.
    local: bool,
}

impl Root {
    fn new(path: String, start_id: u64) -> Root {
        let sensitive = case_sensitive(&path);
        let is_dir = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir());
        let local = probe_local_volume(&path) == VolumeLocality::Local;
        Root { path, sensitive, start_id, is_dir, local }
    }

    fn apply_locality(&mut self, probe: VolumeLocality) {
        match probe {
            VolumeLocality::Local => self.local = true,
            VolumeLocality::Missing => {}
            VolumeLocality::RemoteOrError => self.local = false,
        }
    }

    fn refresh_local(&mut self, retiring: bool) {
        let probe = probe_local_volume(&self.path);
        if probe == VolumeLocality::Local {
            self.is_dir = std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_dir());
        }
        if probe == VolumeLocality::Missing && !retiring {
            self.local = false;
        } else {
            self.apply_locality(probe);
        }
    }
}

/// Whether the volume of `path` is case-sensitive; the macOS default
/// (insensitive) when that can't be told.
fn case_sensitive(path: &str) -> bool {
    let Ok(c) = std::ffi::CString::new(path) else { return false };
    // SAFETY: a NUL-terminated path.
    unsafe { libc::pathconf(c.as_ptr(), libc::_PC_CASE_SENSITIVE) == 1 }
}

/// The newest event id FSEvents has issued so far.
fn current_event_id() -> u64 {
    // SAFETY: takes no arguments.
    unsafe { FSEventsGetCurrentEventId() }
}

/// `path` spelled as `root` if it is or is inside it, else None.
fn spell(path: &str, root: &str, sensitive: bool) -> Option<String> {
    let head = path.get(..root.len())?;
    let rest = &path[root.len()..];
    let same = if sensitive { head == root } else { head.eq_ignore_ascii_case(root) };
    (same && (rest.is_empty() || rest.starts_with('/'))).then(|| format!("{root}{rest}"))
}

/// The bind source `path` is or is inside, and `path` spelled as that source
/// is written. Mac folders ignore case unless their volume says otherwise,
/// and FSEvents may spell a path as it is on disk rather than as the bind
/// source was written.
fn root_of<'a>(path: &str, roots: &'a [Root]) -> Option<(&'a Root, String)> {
    roots.iter().find_map(|r| spell(path, &r.path, r.sensitive).map(|s| (r, s)))
}

fn under(path: &str, roots: &[Root]) -> Option<String> {
    root_of(path, roots).map(|(_, s)| s)
}

/// Whether an event is to be ignored: the end of a history replay, or a
/// change under a source from before the source was added. Root-changed and
/// mount events carry no id and always count; a path under no source (a
/// lost-changes event for a folder above one) is left to the caller. Under
/// nested sources the oldest decides: a parent added later must not hide a
/// change the already-watched child is owed.
fn stale(path: &str, id: u64, flags: u32, roots: &[Root]) -> bool {
    if flags & flag::HISTORY_DONE != 0 {
        return true;
    }
    if flags & (flag::ROOT_CHANGED | flag::MOUNT | flag::UNMOUNT) != 0 {
        return false;
    }
    roots
        .iter()
        .filter(|r| spell(path, &r.path, r.sensitive).is_some())
        .map(|r| r.start_id)
        .min()
        .is_some_and(|start| id <= start)
}

/// `dir` without trailing slashes ("/" stays).
fn trimmed(dir: &str) -> &str {
    let t = dir.trim_end_matches('/');
    if t.is_empty() { "/" } else { t }
}

/// What a path was when last looked at: enough to tell what changed.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Meta {
    dir: bool,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    mode: u32,
    owner: (u32, u32),
}

impl Meta {
    /// The path's Meta, and whether it was made since `since`.
    fn of(path: &str, since: std::time::SystemTime) -> Option<(Meta, bool)> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(path).ok()?;
        let new = m.created().is_ok_and(|t| t >= since);
        Some((Meta { dir: m.is_dir(), ino: m.ino(), size: m.size(), mtime: (m.mtime(), m.mtime_nsec()), ctime: (m.ctime(), m.ctime_nsec()), mode: m.mode(), owner: (m.uid(), m.gid()) }, new))
    }
}

/// What changed, from what the path was and is. FSEvents' flags only say
/// which paths to look at: they keep a path's earlier changes (a chmod
/// after a write still says "modified"), and can be lost in a storm.
/// `new`: the path was made since watching began, so unknown means created.
/// `flags`: FSEvents' flags for the path, used only for a path not known
/// before, where there is nothing to compare with: a created or renamed
/// path that is there is created, a removed or renamed one that is gone is
/// deleted. A rescan (`flags` says changes were lost, with no item flag)
/// only records a path it hasn't seen.
fn ops(was: Option<Meta>, now: Option<Meta>, new: bool, flags: u32) -> Vec<char> {
    let quiet = flags & flag::LOST != 0 && flags & flag::ITEM == 0;
    match (was, now) {
        (None, None) => if flags & (flag::REMOVED | flag::RENAMED) != 0 { vec!['D'] } else { Vec::new() },
        (Some(_), None) => vec!['D'],
        // A file made with content: created, then written, as in the VM.
        (None, Some(n)) if new => if n.dir { vec!['C'] } else { vec!['C', 'M'] },
        // Here before watching began and not seen since: the flags say what
        // happened (a folder gets nothing but its creation: children say more).
        (None, Some(n)) if flags & (flag::CREATED | flag::RENAMED) != 0 => if n.dir { vec!['C'] } else { vec!['C', 'M'] },
        (None, Some(_)) if quiet => Vec::new(),
        (None, Some(n)) => if n.dir { Vec::new() } else { vec!['M'] },
        // Folders: a child's change moves a folder's times, which Linux
        // doesn't report on the folder; only its own mode or owner count,
        // and another folder taking its name (rm -rf and mkdir, or mv onto
        // it), which the guest must look up again.
        (Some(w), Some(n)) if n.dir => {
            if !w.dir || w.ino != n.ino {
                vec!['D', 'C']
            } else if (w.mode, w.owner) != (n.mode, n.owner) {
                vec!['A']
            } else {
                Vec::new()
            }
        }
        (Some(w), Some(n)) => {
            if w.dir {
                vec!['D', 'C', 'M']
            } else if w.ino != n.ino || w.size != n.size || w.mtime != n.mtime {
                // Written, or replaced by a rename onto it (how editors save).
                vec!['M']
            } else if w.ctime != n.ctime || (w.mode, w.owner) != (n.mode, n.owner) {
                vec!['A']
            } else {
                Vec::new()
            }
        }
    }
}

/// Every path looked at since watching began, as it was then.
struct Known {
    paths: HashMap<String, Meta>,
    /// Used for a path under no source in `starts`.
    since: std::time::SystemTime,
    /// When each source began to be watched: a file made before that isn't new.
    starts: Vec<(String, std::time::SystemTime)>,
}

/// Paths remembered at most; past it, the oldest knowledge is dropped (a
/// path then counts as "here before watching began").
const MAX_KNOWN: usize = 200_000;
/// Paths a rescan looks at at most.
const MAX_RESCAN: usize = 100_000;

impl Known {
    fn new() -> Known {
        // A second back: a file made just before the stream started is new.
        Known { paths: HashMap::new(), since: std::time::SystemTime::now() - Duration::from_secs(1), starts: Vec::new() }
    }

    /// Follows the set of sources: a source new here starts being watched
    /// now, one gone has its paths forgotten.
    fn sync(&mut self, roots: &[Root]) {
        self.starts.retain(|(p, _)| roots.iter().any(|r| r.path == *p));
        for r in roots {
            if !self.starts.iter().any(|(p, _)| *p == r.path) {
                // A second back: a file made just before it was added is new.
                self.starts.push((r.path.clone(), std::time::SystemTime::now() - Duration::from_secs(1)));
            }
        }
        self.paths.retain(|p, _| under(p, roots).is_some());
    }

    /// The time before which a file under the source of `path` isn't new.
    fn since_of(&self, path: &str) -> std::time::SystemTime {
        // `path` is spelled as its source, so an exact match is right.
        self.starts.iter().find(|(r, _)| spell(path, r, true).is_some()).map_or(self.since, |(_, t)| *t)
    }

    /// What changed at `path` since it was last looked at, remembering now.
    fn check(&mut self, path: &str, flags: u32) -> Vec<char> {
        let now = Meta::of(path, self.since_of(path));
        let was = match now {
            Some((m, _)) => {
                if self.paths.len() >= MAX_KNOWN && !self.paths.contains_key(path) {
                    self.paths.clear();
                }
                self.paths.insert(path.to_owned(), m)
            }
            None => self.paths.remove(path),
        };
        ops(was, now.map(|n| n.0), now.is_some_and(|n| n.1), flags)
    }

    /// The paths to look at after FSEvents lost changes under `dir`: what's
    /// there now and what was known there, inside the bind sources only.
    fn rescan(&self, dir: &str, roots: &[Root]) -> Vec<String> {
        let dir = trimmed(dir);
        // Every source `dir` is, or is above ("/" is above all of them) ...
        let mut tops: Vec<String> = roots.iter().filter(|r| dir == "/" || spell(&r.path, dir, r.sensitive).is_some()).map(|r| r.path.clone()).collect();
        // ... and `dir` itself when it is inside one.
        if let Some(d) = under(dir, roots) {
            tops.push(d);
        }
        let mut out = Vec::new();
        for top in tops {
            out.extend(self.paths.keys().filter(|p| spell(p, &top, true).is_some()).cloned());
            let mut stack = vec![top];
            while let Some(p) = stack.pop() {
                if out.len() >= MAX_RESCAN {
                    break;
                }
                if let Ok(entries) = std::fs::read_dir(&p) {
                    for e in entries.flatten() {
                        let child = format!("{p}/{}", e.file_name().to_string_lossy());
                        if e.file_type().is_ok_and(|t| t.is_dir()) {
                            stack.push(child.clone());
                        }
                        out.push(child);
                    }
                }
                out.push(p);
            }
        }
        out
    }
}

mod flag {
    pub const MUST_SCAN_SUB_DIRS: u32 = 0x1;
    pub const USER_DROPPED: u32 = 0x2;
    pub const KERNEL_DROPPED: u32 = 0x4;
    /// Changes under the path were lost.
    pub const LOST: u32 = MUST_SCAN_SUB_DIRS | USER_DROPPED | KERNEL_DROPPED;
    pub const CREATED: u32 = 0x100;
    pub const REMOVED: u32 = 0x200;
    pub const RENAMED: u32 = 0x800;
    pub const HISTORY_DONE: u32 = 0x10;
    pub const ROOT_CHANGED: u32 = 0x20;
    pub const MOUNT: u32 = 0x40;
    pub const UNMOUNT: u32 = 0x80;
    /// Every flag that says what happened to an item.
    pub const ITEM: u32 = 0xff00;
}

// FSEvents (CoreServices), CoreFoundation and libdispatch, as much as this uses.
type FSEventStreamRef = *mut c_void;
type CFRef = *const c_void;

#[repr(C)]
struct FSEventStreamContext {
    version: isize,
    info: *mut c_void,
    retain: *const c_void,
    release: *const c_void,
    copy_description: *const c_void,
}

type Callback = extern "C" fn(FSEventStreamRef, *mut c_void, usize, *mut c_void, *const u32, *const u64);

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    fn FSEventStreamCreate(alloc: CFRef, cb: Callback, ctx: *const FSEventStreamContext, paths: CFRef, since: u64, latency: f64, flags: u32) -> FSEventStreamRef;
    fn FSEventStreamSetDispatchQueue(stream: FSEventStreamRef, queue: *mut c_void);
    fn FSEventStreamStart(stream: FSEventStreamRef) -> u8;
    fn FSEventStreamFlushSync(stream: FSEventStreamRef);
    fn FSEventStreamStop(stream: FSEventStreamRef);
    fn FSEventStreamInvalidate(stream: FSEventStreamRef);
    fn FSEventStreamRelease(stream: FSEventStreamRef);
    fn FSEventsGetCurrentEventId() -> u64;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFTypeArrayCallBacks: u8;
    fn CFStringCreateWithBytes(alloc: CFRef, bytes: *const u8, len: isize, encoding: u32, external: u8) -> CFRef;
    fn CFArrayCreate(alloc: CFRef, values: *const CFRef, count: isize, callbacks: *const u8) -> CFRef;
    fn CFRelease(cf: CFRef);
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_sync_f(queue: *mut c_void, ctx: *mut c_void, work: extern "C" fn(*mut c_void));
}

const UTF8: u32 = 0x0800_0100;
const SINCE_NOW: u64 = u64::MAX;
const CREATE_NO_DEFER: u32 = 0x2;
const CREATE_WATCH_ROOT: u32 = 0x4;
const CREATE_FILE_EVENTS: u32 = 0x10;

/// What the callback has: where to send changes, and the bind sources, so
/// only their changes are copied out of FSEvents (a bind-mounted file is
/// watched through its whole folder, often the home folder).
struct Info {
    tx: Sender<Vec<(String, u32)>>,
    roots: Vec<Root>,
    warned: AtomicBool,
    /// The highest event id delivered so far.
    last: Arc<AtomicU64>,
}

/// A running FSEvents stream; dropping it stops it.
struct Stream(FSEventStreamRef, Arc<AtomicU64>);

// SAFETY: the stream is only started and torn down from the thread that
// owns this, and FSEvents' calls are thread-safe.
unsafe impl Send for Stream {}

extern "C" fn on_events(_: FSEventStreamRef, info: *mut c_void, n: usize, paths: *mut c_void, flags: *const u32, ids: *const u64) {
    // SAFETY: FSEvents passes `n` C strings and `n` flags, and `info` is the
    // Info this stream was made with, freed only by `release_info` once the
    // stream is gone.
    let (info, paths, flags) = unsafe { (&*(info as *const Info), std::slice::from_raw_parts(paths as *const *const c_char, n), std::slice::from_raw_parts(flags, n)) };
    // SAFETY: as above, `n` ids.
    let ids = unsafe { std::slice::from_raw_parts(ids, n) };
    if let Some(&max) = ids.iter().max() {
        info.last.fetch_max(max, Ordering::Relaxed);
    }
    let mut events = Vec::new();
    for ((p, &f), &id) in paths.iter().zip(flags).zip(ids) {
        let lost = f & flag::LOST != 0;
        if lost && !info.warned.swap(true, Ordering::Relaxed) {
            crate::diag::info!("FSEvents dropped changes to bind mounts; looking at the files again");
        }
        // SAFETY: a NUL-terminated path from FSEvents.
        let Ok(path) = unsafe { CStr::from_ptr(*p) }.to_str() else { continue };
        if stale(path, id, f, &info.roots) {
            continue;
        }
        let affects_rebuild_root = f & ROOT_TOPOLOGY_EVENTS != 0
            && info.roots.iter().any(|root| (root.is_dir || !root.local) && path_affects_root(path, root));
        let affects_file_root = f & ROOT_TOPOLOGY_EVENTS != 0
            && info.roots.iter().any(|root| !root.is_dir && root.local && path_affects_root(path, root));
        let matched_any_root = info.roots.iter().any(|root| path_affects_root(path, root));
        let changes = watch_changes_for(f, affects_rebuild_root, affects_file_root);
        if changes != 0 {
            record_watch_changes(changes, path, matched_any_root);
        }
        // A lost-changes event may name a folder above a bind source.
        if changes != 0 || under(path, &info.roots).is_some() {
            events.push((path.to_owned(), f));
        }
    }
    if !events.is_empty() {
        let _ = info.tx.send(events);
    }
}

/// The context's release: FSEvents calls it once the stream is released and
/// no callback can run again.
extern "C" fn release_info(info: *const c_void) {
    // SAFETY: the Box made in Stream::start, released once.
    drop(unsafe { Box::from_raw(info as *mut Info) });
}

fn queue() -> *mut c_void {
    static QUEUE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    // SAFETY: a serial queue made once and kept for the process's life.
    *QUEUE.get_or_init(|| unsafe { dispatch_queue_create(c"dev.kiri.watch".as_ptr(), std::ptr::null()) } as usize) as *mut c_void
}

impl Stream {
    fn flush_sync(&self) {
        // Must only be called from `kiri-watch`, never from `queue()`.
        // SAFETY: `self.0` is a started FSEvents stream owned by this thread.
        unsafe { FSEventStreamFlushSync(self.0) };
    }

    fn start(dirs: &[String], roots: Vec<Root>, tx: Sender<Vec<(String, u32)>>, since: u64, cur: u64) -> std::io::Result<Stream> {
        // Until an event comes, a restart resumes from where this one began.
        let last = Arc::new(AtomicU64::new(if since == SINCE_NOW { cur } else { since }));
        let info = Box::into_raw(Box::new(Info { tx, roots, warned: AtomicBool::new(false), last: last.clone() }));
        // SAFETY: CoreFoundation objects made and released here. FSEvents
        // owns `info` from FSEventStreamCreate on and frees it through
        // `release_info`; before that it is still ours.
        unsafe {
            let strings: Vec<CFRef> = dirs.iter().map(|d| CFStringCreateWithBytes(std::ptr::null(), d.as_ptr(), d.len() as isize, UTF8, 0)).filter(|s| !s.is_null()).collect();
            let array = CFArrayCreate(std::ptr::null(), strings.as_ptr(), strings.len() as isize, &raw const kCFTypeArrayCallBacks);
            for s in &strings {
                CFRelease(*s);
            }
            let ctx = FSEventStreamContext { version: 0, info: info.cast(), retain: std::ptr::null(), release: release_info as *const c_void, copy_description: std::ptr::null() };
            let stream = FSEventStreamCreate(std::ptr::null(), on_events, &ctx, array, since, LATENCY, CREATE_FILE_EVENTS | CREATE_NO_DEFER | CREATE_WATCH_ROOT);
            CFRelease(array);
            if stream.is_null() {
                drop(Box::from_raw(info));
                return Err(std::io::Error::other("FSEventStreamCreate failed"));
            }
            FSEventStreamSetDispatchQueue(stream, queue());
            if FSEventStreamStart(stream) == 0 {
                FSEventStreamInvalidate(stream);
                FSEventStreamRelease(stream);
                return Err(std::io::Error::other("FSEventStreamStart failed"));
            }
            Ok(Stream(stream, last))
        }
    }
}

extern "C" fn tear_down(stream: *mut c_void) {
    // SAFETY: a started stream, torn down once.
    unsafe {
        FSEventStreamStop(stream);
        FSEventStreamInvalidate(stream);
        FSEventStreamRelease(stream);
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // On the stream's own serial queue, so no callback is running while
        // it stops. Never called from that queue (only from kiri-watch).
        // SAFETY: the queue lives for the process; the stream is ours.
        unsafe { dispatch_sync_f(queue(), self.0, tear_down) };
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cached_mount_layout_revalidates_only_on_change() {
        use super::{MountIdentity, MountLayout, MountUpdate, RESCAN, mount_affects_root};
        use std::time::Instant;

        let at = Instant::now();
        let mut layout = MountLayout::default();
        let entry = |target: &str, source: &str, id: i32, fs_type_name: &str, local: bool| MountIdentity {
            target: target.to_owned(),
            source: source.as_bytes().to_vec(),
            id: [id, 0],
            fs_type: 1,
            fs_type_name: fs_type_name.to_owned(),
            local,
        };
        let one = |source: &str, id, fs_type_name, local| Some(vec![entry("/Volumes/Share", source, id, fs_type_name, local)]);
        assert_eq!(
            layout.update(at, false, || one("/dev/disk1", 1, "apfs", true)),
            MountUpdate { usable: true, full_recheck: true, changed_targets: Vec::new() }
        );
        assert_eq!(
            layout.update(at, false, || panic!("reread unchanged within interval")),
            MountUpdate { usable: true, full_recheck: false, changed_targets: Vec::new() }
        );
        assert_eq!(
            layout.update(at + RESCAN, false, || one("/dev/disk1", 1, "apfs", true)),
            MountUpdate { usable: true, full_recheck: false, changed_targets: Vec::new() }
        );
        // Unrelated volume mount reports only that target so idle roots on other mounts stay untouched.
        assert_eq!(
            layout.update(at + RESCAN * 2, false, || {
                Some(vec![entry("/Volumes/Share", "/dev/disk1", 1, "apfs", true), entry("/Volumes/USB", "/dev/disk2", 9, "exfat", true)])
            }),
            MountUpdate { usable: true, full_recheck: false, changed_targets: vec!["/Volumes/USB".into()] }
        );
        assert!(!mount_affects_root("/Volumes/USB", "/Volumes/Share/app", false));
        assert!(mount_affects_root("/Volumes/Share", "/Volumes/Share/app", false));
        assert!(mount_affects_root("/Volumes/Share/app/sub", "/Volumes/Share/app", false));
        assert!(!mount_affects_root("/Volumes/Share2", "/Volumes/Share/app", false));

        // Remote or FUSE submount beneath a local root disqualifies the long lease.
        assert_eq!(
            layout.update(at + RESCAN * 3, false, || {
                Some(vec![
                    entry("/Volumes/Share", "/dev/disk1", 1, "apfs", true),
                    entry("/Volumes/Share/app/remote", "server:/share", 3, "smbfs", false),
                    entry("/Volumes/Share/fuse-dir", "macfuse@0", 4, "macfuse", true),
                ])
            }),
            MountUpdate {
                usable: true,
                full_recheck: false,
                changed_targets: vec![
                    "/Volumes/Share/app/remote".into(),
                    "/Volumes/Share/fuse-dir".into(),
                    "/Volumes/USB".into(),
                ],
            }
        );
        assert!(layout.has_remote_submount("/Volumes/Share/app", false));
        assert!(layout.has_remote_submount("/Volumes/Share/fuse-dir", false));
        assert!(!layout.has_remote_submount("/Volumes/Other", false));

        // Unavailable mount table fails closed and triggers full recheck on recovery.
        assert_eq!(
            layout.update(at + RESCAN * 4, false, || None),
            MountUpdate { usable: false, full_recheck: false, changed_targets: Vec::new() }
        );
        assert!(layout.has_remote_submount("/Volumes/Other", false));
        assert_eq!(
            layout.update(at + RESCAN * 5, false, || one("/dev/disk1", 2, "apfs", true)),
            MountUpdate { usable: true, full_recheck: true, changed_targets: Vec::new() }
        );
    }

    #[test]
    fn watcher_invalidation_distinguishes_root_replacement_from_mount_churn() {
        use super::{
            PendingWatchChanges, REBUILD_STREAM, RECHECK_ALL, RECHECK_LOCALITY, REFRESH_MOUNTS,
            path_affects_root, rebuild_needed_for_live_roots, record_watch_changes, take_watch_changes,
            watch_changes_for,
        };

        assert_eq!(watch_changes_for(flag::CREATED | flag::RENAMED, false, false), 0);
        // Single-file atomic save / symlink replacement rechecks locality only (never rebuilds stream).
        assert_eq!(watch_changes_for(flag::RENAMED, false, true), RECHECK_LOCALITY);
        // Unrelated mount/unmount refreshes the mount table without forcing full-root expiry.
        assert_eq!(watch_changes_for(flag::MOUNT | flag::UNMOUNT, false, false), REFRESH_MOUNTS);
        assert_eq!(watch_changes_for(flag::LOST, false, false), REFRESH_MOUNTS | RECHECK_ALL);
        assert_eq!(watch_changes_for(flag::ROOT_CHANGED, false, false), RECHECK_LOCALITY | REBUILD_STREAM);
        assert_eq!(watch_changes_for(flag::RENAMED, true, false), RECHECK_LOCALITY | REBUILD_STREAM);

        // Case-insensitive root matching follows the root volume's sensitivity.
        let ci = root("/Users/alice/app", false, 0);
        let cs = root("/Volumes/cs/app", true, 0);
        assert!(path_affects_root("/Users/Alice/App", &ci));
        assert!(path_affects_root("/Users/ALICE", &ci));
        assert!(!path_affects_root("/Users/Alice/App2", &ci));
        assert!(!path_affects_root("/Volumes/cs/App", &cs));
        assert!(path_affects_root("/Volumes/cs/app", &cs));

        // Deleting a retiring root scopes both rebuild_paths and recheck_paths
        // to that root without setting recheck_all_mounts or touching live mounts (#1043).
        let _ = take_watch_changes();
        record_watch_changes(RECHECK_LOCALITY | REBUILD_STREAM, "/tmp/retiring", true);
        let (retiring_change, _) = take_watch_changes();
        assert!(!retiring_change.recheck_all_mounts);
        assert!(!retiring_change.force_mount_read);
        assert_eq!(retiring_change.recheck_paths, vec!["/tmp/retiring".to_owned()]);
        assert_eq!(retiring_change.rebuild_paths, vec!["/tmp/retiring".to_owned()]);

        let roots = [root("/tmp/live", false, 1), root("/tmp/retiring", false, 2)];
        let live = vec!["/tmp/live".to_owned()];
        assert!(!rebuild_needed_for_live_roots(&retiring_change, &roots, &live));
        assert!(!retiring_change.recheck_paths.iter().any(|p| path_affects_root(p, &roots[0])));

        let live_change = PendingWatchChanges {
            force_mount_read: false,
            recheck_all_mounts: false,
            recheck_paths: vec!["/tmp/LIVE".to_owned()],
            rebuild_all: false,
            rebuild_paths: vec!["/tmp/LIVE".to_owned()],
        };
        assert!(rebuild_needed_for_live_roots(&live_change, &roots, &live));

        // Single-file bind replaced by a symlink flips `local` from true to false on refresh_local.
        let sym_dir = std::env::temp_dir().join(format!("kiri-watch-filesym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sym_dir);
        std::fs::create_dir_all(&sym_dir).unwrap();
        let real_f = sym_dir.join("real.txt");
        let bound_f = sym_dir.join("bound.txt");
        std::fs::write(&real_f, "ok").unwrap();
        std::fs::write(&bound_f, "v1").unwrap();
        let mut file_root = Root::new(bound_f.display().to_string(), 1);
        assert!(file_root.local && !file_root.is_dir);
        std::fs::remove_file(&bound_f).unwrap();
        std::os::unix::fs::symlink(&real_f, &bound_f).unwrap();
        file_root.refresh_local(false);
        assert!(!file_root.local, "replacing a single-file bind with a symlink must drop local lease");
        let _ = std::fs::remove_dir_all(&sym_dir);

        // Symlinked root paths must not be treated as local for long cache leases.
        let dir = std::env::temp_dir().join(format!("kiri-watch-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let real = dir.join("real");
        let link = dir.join("link");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(Root::new(real.display().to_string(), 1).local);
        assert!(!Root::new(link.display().to_string(), 1).local, "symlinked bind root must not hold a local lease");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::{Known, Meta, Root, flag, ops, since_for, stale, trimmed, under, SINCE_NOW};

    fn root(path: &str, sensitive: bool, start_id: u64) -> Root {
        Root { path: path.to_owned(), sensitive, start_id, is_dir: true, local: true }
    }

    fn file(size: u64, mtime: i64, ctime: i64, mode: u32) -> Option<Meta> {
        Some(Meta { dir: false, ino: 1, size, mtime: (mtime, 0), ctime: (ctime, 0), mode, owner: (501, 20) })
    }

    #[test]
    fn what_each_change_means() {
        // Made since watching began: created and written; a folder created.
        assert_eq!(ops(None, file(1, 1, 1, 0o644), true, 0), ['C', 'M']);
        assert_eq!(ops(None, Some(Meta { dir: true, ..file(0, 1, 1, 0o755).unwrap() }), true, 0), ['C']);
        // Written, or replaced by a rename (a new inode).
        assert_eq!(ops(file(1, 1, 1, 0o644), file(2, 2, 2, 0o644), false, 0), ['M']);
        assert_eq!(ops(file(1, 1, 1, 0o644), Some(Meta { ino: 2, ..file(1, 1, 1, 0o644).unwrap() }), false, 0), ['M']);
        // chmod after a write: only the attributes, whatever FSEvents' flags say.
        assert_eq!(ops(file(2, 2, 2, 0o644), file(2, 2, 3, 0o600), false, 0), ['A']);
        // Nothing changed (a stale event): nothing.
        assert!(ops(file(1, 1, 1, 0o644), file(1, 1, 1, 0o644), false, 0).is_empty());
        // Gone.
        assert_eq!(ops(file(1, 1, 1, 0o644), None, false, 0), ['D']);
        assert!(ops(None, None, false, 0).is_empty());
        // A folder's times move with its children: not reported.
        let d = Meta { dir: true, ..file(0, 1, 1, 0o755).unwrap() };
        assert!(ops(Some(d), Some(Meta { mtime: (9, 0), ctime: (9, 0), ..d }), false, 0).is_empty());
        // Another folder under its name: the old one deleted, a new one created.
        assert_eq!(ops(Some(d), Some(Meta { ino: 2, ..d }), false, 0), ['D', 'C']);
        // Here before watching began, first seen now.
        assert_eq!(ops(None, file(1, 1, 1, 0o644), false, 0), ['M']);
    }

    #[test]
    fn known_paths() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("f").display().to_string();
        let mut k = Known::new();
        std::fs::write(&f, "a").unwrap();
        assert_eq!(k.check(&f, 0), ['C', 'M']);
        assert!(k.check(&f, 0).is_empty());
        std::fs::write(&f, "bb").unwrap();
        assert_eq!(k.check(&f, 0), ['M']);
        std::fs::remove_file(&f).unwrap();
        assert_eq!(k.check(&f, 0), ['D']);
        // A lost-changes rescan finds a file FSEvents never named.
        std::fs::write(&f, "c").unwrap();
        let roots = [root(&dir.display().to_string(), false, 0)];
        assert!(k.rescan(&roots[0].path, &roots).contains(&f));
        // From "/", or a path with a trailing slash, too.
        assert!(k.rescan("/", &roots).contains(&f));
        assert!(k.rescan(&format!("{}/", roots[0].path), &roots).contains(&f));
        assert!(k.rescan(&format!("{}//", roots[0].path), &roots).contains(&f));
        assert_eq!(trimmed("///"), "/");
        assert_eq!(trimmed("/a/b//"), "/a/b");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unknown_paths_by_flags() {
        let was_here = file(1, 1, 1, 0o644);
        let d = Some(Meta { dir: true, ..file(0, 1, 1, 0o755).unwrap() });
        // Gone and never looked at: removed or renamed says deleted.
        assert_eq!(ops(None, None, false, flag::REMOVED), ['D']);
        assert_eq!(ops(None, None, false, flag::RENAMED), ['D']);
        assert!(ops(None, None, false, flag::CREATED).is_empty());
        assert!(ops(None, None, false, 0).is_empty());
        // There and never looked at: created or renamed (the new name of a
        // rename, whose birth is old) is created; a plain write is modified.
        assert_eq!(ops(None, was_here, false, flag::RENAMED), ['C', 'M']);
        assert_eq!(ops(None, was_here, false, flag::CREATED), ['C', 'M']);
        assert_eq!(ops(None, d, false, flag::RENAMED), ['C']);
        assert_eq!(ops(None, was_here, false, 0x1000), ['M']);
    }

    #[test]
    fn deleting_and_renaming_what_was_never_looked_at() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-del-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        let (a, b, c) = (dir.join("a").display().to_string(), dir.join("b").display().to_string(), dir.join("sub/c").display().to_string());
        std::fs::write(&a, "x").unwrap();
        std::fs::write(&c, "x").unwrap();
        let mut k = Known::new();
        k.since += std::time::Duration::from_secs(3600); // everything here predates watching
        std::fs::rename(&a, &b).unwrap();
        assert_eq!(k.check(&a, flag::RENAMED), ['D']);
        assert_eq!(k.check(&b, flag::RENAMED), ['C', 'M']);
        // rm -rf: the file and then the folder, both reported removed.
        std::fs::remove_dir_all(dir.join("sub")).unwrap();
        assert_eq!(k.check(&c, flag::REMOVED), ['D']);
        assert_eq!(k.check(&dir.join("sub").display().to_string(), flag::REMOVED), ['D']);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_replaced_by_another_is_deleted_and_created() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-dir-{}", std::process::id()));
        let (a, b) = (dir.join("a"), dir.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        let p = a.display().to_string();
        let mut k = Known::new();
        assert_eq!(k.check(&p, flag::CREATED), ['C']);
        // Its mode alone: attributes.
        std::fs::set_permissions(&a, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        assert_eq!(k.check(&p, 0), ['A']);
        // `mv b a` onto the empty folder: same name and kind, another folder.
        std::fs::rename(&b, &a).unwrap();
        assert_eq!(k.check(&p, flag::RENAMED), ['D', 'C']);
        assert!(k.check(&p, 0).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_replaced_by_safe_write_rename_is_reported_even_at_same_size() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-safewrite-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("app.ts");
        let tmp = dir.join(".app.ts.tmp");
        let p = target.display().to_string();

        std::fs::write(&target, "same").unwrap();
        let mut k = Known::new();
        assert_eq!(k.check(&p, flag::CREATED), ['C', 'M']);
        assert!(k.check(&p, 0).is_empty());

        // Safe-write rename with identical byte length: new inode must still emit 'M'.
        std::fs::write(&tmp, "diff").unwrap();
        std::fs::rename(&tmp, &target).unwrap();
        assert_eq!(k.check(&p, flag::RENAMED), ['M']);
        assert!(k.check(&p, 0).is_empty());

        // Pre-existing file never seen by Known before its first safe-write rename.
        let pre = dir.join("pre.ts");
        let pre_p = pre.display().to_string();
        std::fs::write(&pre, "v0").unwrap();
        let mut k2 = Known::new();
        k2.since += std::time::Duration::from_secs(3600);
        std::fs::write(&tmp, "v1").unwrap();
        std::fs::rename(&tmp, &pre).unwrap();
        assert_eq!(k2.check(&pre_p, flag::RENAMED), ['C', 'M']);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prefix_confusion_and_poison_paths_outside_roots_are_ignored() {
        let roots = [root("/Users/a/app", false, 0), root("/opt/work", false, 0)];
        // Exact prefix collision must never match.
        assert_eq!(under("/Users/a/app2/file.ts", &roots), None);
        assert_eq!(under("/opt/work2/file.ts", &roots), None);
        assert_eq!(under("/opt/work_evil/file.ts", &roots), None);
        // Paths outside roots are ignored.
        assert_eq!(under("/etc/passwd", &roots), None);
        assert_eq!(under("", &roots), None);
        // Unicode, spaces, and dot-prefixed temp files inside a root stay scoped.
        assert_eq!(under("/Users/a/app/.app.ts.tmp", &roots).as_deref(), Some("/Users/a/app/.app.ts.tmp"));
        assert_eq!(under("/Users/a/app/dir with space/café.ts", &roots).as_deref(), Some("/Users/a/app/dir with space/café.ts"));
        assert_eq!(under("/opt/work/..hidden", &roots).as_deref(), Some("/opt/work/..hidden"));
    }

    #[test]
    fn a_rescan_stays_silent_about_files_it_never_saw() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-rescan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (old, young) = (dir.join("old").display().to_string(), dir.join("young").display().to_string());
        std::fs::write(&old, "x").unwrap();
        let mut k = Known::new();
        k.since += std::time::Duration::from_secs(3600);
        assert!(k.check(&old, flag::LOST).is_empty());
        // Remembered now, so a real change is seen.
        std::fs::write(&old, "yy").unwrap();
        assert_eq!(k.check(&old, 0), ['M']);
        // Born since watching began: created even in a rescan.
        k.since -= std::time::Duration::from_secs(7200);
        std::fs::write(&young, "x").unwrap();
        assert_eq!(k.check(&young, flag::LOST), ['C', 'M']);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_stream_starts_where_the_old_one_stopped() {
        assert_eq!(since_for(0), SINCE_NOW);
        assert_eq!(since_for(12345), 12345);
    }

    #[test]
    fn only_inside_bind_sources() {
        let roots = [root("/Users/a/app", false, 0), root("/Users/a/.env", false, 0)];
        assert_eq!(under("/Users/a/app/src/main.js", &roots).as_deref(), Some("/Users/a/app/src/main.js"));
        assert_eq!(under("/Users/a/.env", &roots).as_deref(), Some("/Users/a/.env"));
        assert_eq!(under("/users/A/App/src/main.js", &roots).as_deref(), Some("/Users/a/app/src/main.js"));
        assert_eq!(under("/Users/a/application/x", &roots), None);
        assert_eq!(under("/Users/a/.envrc", &roots), None);
    }

    #[test]
    fn case_is_kept_on_case_sensitive_volumes() {
        let roots = [root("/Volumes/cs/app", true, 0)];
        assert_eq!(under("/Volumes/cs/app/x", &roots).as_deref(), Some("/Volumes/cs/app/x"));
        assert_eq!(under("/Volumes/cs/App/x", &roots), None);
        assert_eq!(under("/volumes/cs/app", &roots), None);
        let roots = [root("/Volumes/cs/app", false, 0)];
        assert_eq!(under("/Volumes/cs/App/x", &roots).as_deref(), Some("/Volumes/cs/app/x"));
    }

    #[test]
    fn events_from_before_a_source_was_added_are_dropped() {
        let roots = [root("/a", false, 0), root("/b", false, 100)];
        // The old source loses nothing; the new one nothing at or before 100.
        assert!(!stale("/a/x", 5, flag::CREATED, &roots));
        assert!(stale("/b/x", 100, flag::CREATED, &roots));
        assert!(stale("/b", 50, flag::CREATED, &roots));
        assert!(!stale("/b/x", 101, flag::CREATED, &roots));
        // History done, whatever its path or id.
        assert!(stale("/a/x", 500, flag::HISTORY_DONE, &roots));
        // Root changed and mounts have no id and always count.
        assert!(!stale("/b", 0, flag::ROOT_CHANGED, &roots));
        assert!(!stale("/b", 0, flag::MOUNT, &roots));
        assert!(!stale("/b", 0, flag::UNMOUNT, &roots));
        // A folder above a source (changes lost) is not under one.
        assert!(!stale("/", 1, flag::MUST_SCAN_SUB_DIRS, &roots));
    }

    #[test]
    fn a_new_parent_source_does_not_hide_its_watched_childs_changes() {
        // /u/app was watched from id 5; a container then binds /u (from 100).
        let roots = [root("/u", false, 100), root("/u/app", false, 5)];
        assert!(!stale("/u/app/x", 50, flag::CREATED, &roots));
        assert!(stale("/u/other", 50, flag::CREATED, &roots));
        assert!(stale("/u/app/x", 5, flag::CREATED, &roots));
    }

    #[test]
    fn a_new_source_counts_only_files_made_after_it_was_added() {
        let dir = std::env::temp_dir().join(format!("kiri-watch-new-{}", std::process::id()));
        let (old_root, new_root) = (dir.join("old"), dir.join("new"));
        std::fs::create_dir_all(&old_root).unwrap();
        std::fs::create_dir_all(&new_root).unwrap();
        let (fo, fnw) = (old_root.join("f").display().to_string(), new_root.join("f").display().to_string());
        std::fs::write(&fo, "x").unwrap();
        std::fs::write(&fnw, "x").unwrap();
        let mut k = Known::new();
        k.sync(&[root(&old_root.display().to_string(), false, 0)]);
        // The second source is added an hour from now, by the clock of its start.
        k.sync(&[root(&old_root.display().to_string(), false, 0), root(&new_root.display().to_string(), false, 9)]);
        for (_, t) in k.starts.iter_mut().filter(|(p, _)| p.ends_with("new")) {
            *t += std::time::Duration::from_secs(3600);
        }
        // Both files were made a moment ago: new in the first source, not in the second.
        assert!(k.since_of(&fo) < k.since_of(&fnw));
        assert_eq!(k.check(&fo, 0), ['C', 'M']);
        assert_eq!(k.check(&fnw, 0), ['M']);
        // Dropping a source forgets its paths and start.
        k.sync(&[root(&old_root.display().to_string(), false, 0)]);
        assert!(!k.paths.contains_key(&fnw) && k.paths.contains_key(&fo));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn keeps_recently_unmounted_sources_across_short_container_gaps() {
        let mut recent = std::collections::HashMap::new();
        let t0 = std::time::Instant::now();
        assert_eq!(super::active_sources(vec!["/tmp/d".into()], &mut recent, t0), vec!["/tmp/d"]);
        // Container exited 50 ms later (`docker run --rm -v`): still watched.
        assert_eq!(super::active_sources(Vec::new(), &mut recent, t0 + std::time::Duration::from_millis(50)), vec!["/tmp/d"]);
        // Expired past KEEP_RECENT (3 s): dropped.
        assert!(super::active_sources(Vec::new(), &mut recent, t0 + std::time::Duration::from_secs(4)).is_empty());
    }

    #[test]
    fn lost_events_flag_triggers_epoch_invalidation() {
        let (_tx, rx) = std::sync::mpsc::channel::<Vec<(String, u32)>>();
        let mut known = Known::new();
        let roots = [root("/tmp/no-such-watch-dir", false, 0)];
        let (normal_lines, lost_normal) = super::format_guest_batch(vec![("/tmp/no-such-watch-dir/a".into(), flag::CREATED)], &rx, &roots, &mut known, true);
        assert!(!lost_normal);
        assert!(!normal_lines.iter().any(|l| l == super::EXPIRE_LINE));

        let (dropped_lines, lost_dropped) = super::format_guest_batch(vec![("/tmp/no-such-watch-dir".into(), flag::KERNEL_DROPPED)], &rx, &roots, &mut known, true);
        assert!(lost_dropped);
        assert_eq!(dropped_lines.first().map(String::as_str), Some(super::EXPIRE_LINE));
        assert_eq!(dropped_lines.last().map(String::as_str), Some(super::LEASE_LINE));

        let (dropped_no_lease, lost_no_lease) = super::format_guest_batch(vec![("/tmp/no-such-watch-dir".into(), flag::KERNEL_DROPPED)], &rx, &roots, &mut known, false);
        assert!(lost_no_lease);
        assert_eq!(dropped_no_lease, vec![super::EXPIRE_LINE]);

        assert!(super::is_local_volume("/tmp"));
        assert!(!super::is_local_volume("/no/such/path/for/statfs"));

        // Start-time expiry triggers for unwatched containers (kiri-k8s) and
        // uncovered bind roots, while already-covered roots skip the extra RPC.
        let active = vec!["/Users/alice/app".to_owned()];
        let covered = vec!["/mnt/mac/Users/alice/app/sub\t/work\trw".to_owned()];
        let uncovered = vec!["/mnt/mac/Users/alice/app2\t/work\trw".to_owned()];
        let nomac = vec!["/var/lib/kiri/vols/v1\t/data\trw".to_owned()];
        assert!(!super::needs_start_expire(&covered, true, &active));
        assert!(super::needs_start_expire(&uncovered, true, &active));
        assert!(super::needs_start_expire(&covered, false, &active));
        assert!(!super::needs_start_expire(&nomac, false, &active));
    }

    #[test]
    fn retiring_a_root_or_deleting_a_local_dir_keeps_active_lease_without_expire() {
        use super::{LeaseAction, VolumeLocality, decide_lease_action, roots_covered_by};

        let old = [root("/tmp/live", false, 10), root("/tmp/old", false, 20)];
        let after_retire = [root("/tmp/live", false, 10)];
        let with_sub = [root("/tmp/live", false, 10), root("/tmp/live/sub", false, 30)];
        let with_new = [root("/tmp/live", false, 10), root("/tmp/other", false, 30)];
        let with_parent = [root("/tmp", false, 30)];

        assert!(roots_covered_by(&after_retire, &old));
        assert!(roots_covered_by(&with_sub, &old));
        assert!(!roots_covered_by(&with_new, &old));
        assert!(!roots_covered_by(&with_parent, &old));
        assert!(!roots_covered_by(&[], &old));

        // A non-local old root never counts as continuous lease coverage.
        let mut remote_old = old.clone();
        remote_old[0].local = false;
        assert!(!roots_covered_by(&after_retire, &remote_old));

        // Pure retirement with an active lease and continuous stream avoids EXPIRE.
        assert_eq!(decide_lease_action(true, true, true, false, true, true), LeaseAction::None);
        assert_eq!(decide_lease_action(true, true, true, true, true, true), LeaseAction::Renew);
        // Adding an uncovered root, starting without a live lease, or non-continuous stream must EXPIRE.
        assert_eq!(decide_lease_action(true, true, true, false, true, false), LeaseAction::ExpireAndRenew);
        assert_eq!(decide_lease_action(true, false, false, true, true, true), LeaseAction::ExpireAndRenew);
        assert_eq!(decide_lease_action(true, false, true, true, true, true), LeaseAction::ExpireAndRenew);
        // Losing lease eligibility revokes the lease.
        assert_eq!(decide_lease_action(false, true, true, false, false, false), LeaseAction::ExpireOnly);
        assert_eq!(decide_lease_action(false, false, false, false, true, false), LeaseAction::ExpireOnly);
        assert_eq!(decide_lease_action(false, false, false, false, false, false), LeaseAction::None);

        // Deleting a previously confirmed local directory (`ENOENT`) preserves
        // locality through `KEEP_RECENT`, while remote/unknown roots stay non-local.
        let dir = std::env::temp_dir().join(format!("kiri-watch-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut local_root = Root::new(dir.display().to_string(), 1);
        assert!(local_root.local);
        std::fs::remove_dir(&dir).unwrap();
        local_root.refresh_local(true);
        assert!(local_root.local, "deleting a local root must not flip local to false");
        local_root.refresh_local(false);
        assert!(!local_root.local, "a missing active root cannot justify renewing the lease");
        local_root.apply_locality(VolumeLocality::Local);
        local_root.apply_locality(VolumeLocality::RemoteOrError);
        assert!(!local_root.local, "remote mount or statfs error must clear local");
        local_root.apply_locality(VolumeLocality::Missing);
        assert!(!local_root.local, "missing path must not promote a non-local root to local");

        let nonexistent = Root::new("/no/such/path/for/statfs".to_owned(), 1);
        assert!(!nonexistent.local);

        // Retiring-root reconciliation shrinks ACTIVE_ROOTS only when a stream
        // is running, and restores it if a concurrent start revives the root.
        let active_now = || {
            super::ACTIVE_ROOTS
                .get_or_init(|| std::sync::Mutex::new(Vec::new()))
                .lock()
                .unwrap()
                .clone()
        };
        let t0 = std::time::Instant::now();
        let mut recent = std::collections::HashMap::new();
        super::set_active_roots(Vec::new());
        let out_no_stream = super::reconcile_retiring_roots(&old, false, &mut recent, t0, vec!["/tmp/live".into()], || vec!["/tmp/live".into()]);
        assert_eq!(out_no_stream, vec!["/tmp/live"]);
        assert!(active_now().is_empty(), "must not publish ACTIVE_ROOTS when stream is None");

        super::set_active_roots(vec!["/tmp/live".into(), "/tmp/old".into()]);
        let mut saw_shrunk_during_reread = false;
        let out_revived = super::reconcile_retiring_roots(&old, true, &mut recent, t0, vec!["/tmp/live".into()], || {
            saw_shrunk_during_reread = active_now() == vec!["/tmp/live".to_owned()];
            vec!["/tmp/live".into(), "/tmp/old".into()]
        });
        assert!(saw_shrunk_during_reread, "ACTIVE_ROOTS must drop retiring root before re-reading live mounts");
        assert_eq!(out_revived, vec!["/tmp/live", "/tmp/old"]);
        assert_eq!(active_now(), vec!["/tmp/live".to_owned(), "/tmp/old".to_owned()]);

        let out_retired = super::reconcile_retiring_roots(
            &old,
            true,
            &mut recent,
            t0 + super::KEEP_RECENT + std::time::Duration::from_secs(1),
            vec!["/tmp/live".into()],
            || vec!["/tmp/live".into()],
        );
        assert_eq!(out_retired, vec!["/tmp/live"]);
        assert_eq!(active_now(), vec!["/tmp/live".to_owned()]);
        super::set_active_roots(Vec::new());

        // Serialized lease send checks both StartExpireState.seq (under LEASE_LOCK)
        // and WATCH_CHANGE_GEN before and after transmission, deferring without
        // false expiry for unrelated events while revoking live invalidations.
        let seq = super::lease_lock().lock().unwrap().seq;
        let watch_gen = super::WATCH_CHANGE_GEN.load(std::sync::atomic::Ordering::Acquire);
        let mut sent = Vec::new();
        assert_eq!(
            super::send_lease_action_serialized(LeaseAction::Renew, seq, watch_gen, || false, |b| {
                sent.extend_from_slice(b);
                Ok(())
            }),
            super::LeaseSendOutcome::SentLease
        );
        assert_eq!(sent, vec![super::LEASE_LINE]);

        // Pre-send watch change defers renewal without prematurely sending EXPIRE_LINE.
        sent.clear();
        super::WATCH_CHANGE_GEN.fetch_add(1, std::sync::atomic::Ordering::Release);
        let pre_outcome = super::send_lease_action_serialized(LeaseAction::ExpireAndRenew, seq, watch_gen, || true, |b| {
            sent.extend_from_slice(b);
            Ok(())
        });
        assert_eq!(pre_outcome, super::LeaseSendOutcome::Deferred { sent: false });
        assert!(sent.is_empty(), "pre-send watch change must defer without false expire");

        // Applying a pre-send deferral on an initial grant keeps lease_sent_at = None
        // and records bump_owed so the very next iteration still sends ExpireAndRenew.
        let mut lease_sent_at = None;
        let mut expire_pending = false;
        let mut bump_owed = false;
        let t_now = std::time::Instant::now();
        assert!(super::apply_lease_outcome(
            LeaseAction::ExpireAndRenew,
            pre_outcome,
            t_now,
            &mut lease_sent_at,
            &mut expire_pending,
            &mut bump_owed,
        ));
        assert!(lease_sent_at.is_none(), "unsent deferred grant must not record a lease");
        assert!(bump_owed);
        assert_eq!(
            decide_lease_action(true, false, false, true, bump_owed, !bump_owed),
            LeaseAction::ExpireAndRenew
        );

        // Pre-send deferral on an ExpireAndRenew while an older lease exists keeps
        // Some(old) and sets bump_owed so the next pass still performs ExpireAndRenew.
        let old_ts = t_now - super::LEASE_TTL - std::time::Duration::from_secs(1);
        let mut lease_sent_at = Some(old_ts);
        let mut bump_owed = false;
        assert!(super::apply_lease_outcome(
            LeaseAction::ExpireAndRenew,
            super::LeaseSendOutcome::Deferred { sent: false },
            t_now,
            &mut lease_sent_at,
            &mut expire_pending,
            &mut bump_owed,
        ));
        assert_eq!(lease_sent_at, Some(old_ts));
        assert!(bump_owed);
        assert_eq!(
            decide_lease_action(true, true, true, false, bump_owed, !bump_owed),
            LeaseAction::ExpireAndRenew
        );

        // Mid-send unrelated event defers with `sent: true`, refreshing even an
        // expired timestamp without sending a false EXPIRE_LINE.
        sent.clear();
        let gen2 = super::WATCH_CHANGE_GEN.load(std::sync::atomic::Ordering::Acquire);
        let mid_outcome = super::send_lease_action_serialized(LeaseAction::Renew, seq, gen2, || false, |b| {
            sent.extend_from_slice(b);
            if b == [super::LEASE_LINE] {
                super::WATCH_CHANGE_GEN.fetch_add(1, std::sync::atomic::Ordering::Release);
            }
            Ok(())
        });
        assert_eq!(mid_outcome, super::LeaseSendOutcome::Deferred { sent: true });
        assert_eq!(sent, vec![super::LEASE_LINE]);
        assert!(super::apply_lease_outcome(
            LeaseAction::Renew,
            mid_outcome,
            t_now,
            &mut lease_sent_at,
            &mut expire_pending,
            &mut bump_owed,
        ));
        assert_eq!(lease_sent_at, Some(t_now), "mid-send transmitted lease must refresh timestamp");
        assert!(!bump_owed);

        // Mid-send live invalidation immediately sends a follow-up EXPIRE_LINE.
        sent.clear();
        let gen3 = super::WATCH_CHANGE_GEN.load(std::sync::atomic::Ordering::Acquire);
        assert_eq!(
            super::send_lease_action_serialized(LeaseAction::Renew, seq, gen3, || true, |b| {
                sent.extend_from_slice(b);
                if b == [super::LEASE_LINE] {
                    super::WATCH_CHANGE_GEN.fetch_add(1, std::sync::atomic::Ordering::Release);
                }
                Ok(())
            }),
            super::LeaseSendOutcome::Stale
        );
        assert_eq!(sent, vec![super::LEASE_LINE, super::EXPIRE_LINE]);

        // Failed ExpireOnly reports FailedExpire so caller retries revocation.
        let gen4 = super::WATCH_CHANGE_GEN.load(std::sync::atomic::Ordering::Acquire);
        assert_eq!(
            super::send_lease_action_serialized(LeaseAction::ExpireOnly, seq, gen4, || false, |_| {
                Err(std::io::Error::other("vsock disconnected"))
            }),
            super::LeaseSendOutcome::FailedExpire
        );

        sent.clear();
        {
            let mut lease = super::lease_lock().lock().unwrap();
            lease.failed = true;
            lease.seq = lease.seq.wrapping_add(1);
        }
        assert_eq!(
            super::send_lease_action_serialized(LeaseAction::Renew, seq, gen4, || false, |b| {
                sent.extend_from_slice(b);
                Ok(())
            }),
            super::LeaseSendOutcome::Stale
        );
        assert!(sent.is_empty(), "stale watcher snapshot must not send L after prepare_start");
        super::lease_lock().lock().unwrap().failed = false;
    }
}
