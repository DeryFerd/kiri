//! Settings → Storage on Windows: where Kiri keeps its WSL 2 distro VHDX
//! (`ext4.vhdx`), recorded in `%LOCALAPPDATA%\Kiri\storage.json` when changed
//! from the default `%LOCALAPPDATA%\Kiri\wsl\<distro>`.
//!
//! Users who never change storage have no `storage.json` and zero behavior
//! change. When a custom path is configured, it must hold `.kiri-storage`:
//! if an external drive letter is unplugged or offline, Kiri refuses to
//! wipe or re-create an empty distro, surfaces `state: "unavailable"` in
//! Settings → Storage, and offers Retry, Change…, or Reset to default.
//!
//! Moving the distro tries native `wsl.exe --manage <distro> --move <dir>`
//! first (Windows 11 / modern WSL 2), falling back to `wsl.exe --export`
//! (with `--vhd` when supported, else `.tar`) -> `wsl.exe --unregister` ->
//! `wsl.exe --import <distro> <dir> <file> --version 2`, rolling back to
//! the original folder if `--import` fails.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// The settings file, under `%LOCALAPPDATA%\Kiri`.
pub const FILE: &str = "storage.json";

/// Written into a custom storage folder once a move completes so an offline
/// drive or an unrelated non-empty folder is never mistaken for Kiri's data.
pub const MARKER: &str = ".kiri-storage";

const MOVING: &str = ".kiri-moving";
const IGNORED: &[&str] = &["desktop.ini", "Thumbs.db", MOVING, MARKER];

/// What `storage.json` holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub path: PathBuf,
    pub previous: Option<PathBuf>,
}

/// Result of checking a target path before moving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub needed: u64,
    pub free: u64,
    pub replaces: bool,
}

/// Whether `dir` holds the marker written by a completed move.
pub fn has_marker(dir: &Path) -> bool {
    dir.join(MARKER).is_file()
}

/// Atomically writes `bytes` to `file` via a sibling temp file + rename.
pub fn write_atomic(file: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = file.with_extension(format!("tmp-{}", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        io::Write::write_all(&mut f, bytes)?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // On Windows fs::rename fails if the destination exists; remove and rename
    // only after the temp file is flushed, keeping the window minimal.
    #[cfg(windows)]
    if file.exists() {
        let _ = fs::remove_file(file);
    }
    fs::rename(&tmp, file).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Writes the marker into `dir`.
pub fn write_marker(dir: &Path) -> io::Result<()> {
    write_atomic(&dir.join(MARKER), b"{\"kiri\":1}\n")
}

/// Reads `Choice` from `file`; `None` when absent.
pub fn read_at(file: &Path) -> io::Result<Option<Choice>> {
    match fs::read(file) {
        Ok(bytes) => {
            let v: serde_json::Value = serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", file.display())))?;
            let path = v["path"]
                .as_str()
                .map(PathBuf::from)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("{}: missing path", file.display())))?;
            let previous = v["previous"].as_str().map(PathBuf::from);
            Ok(Some(Choice { path, previous }))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Writes `Choice` atomically to `file`.
pub fn write_at(file: &Path, choice: &Choice) -> io::Result<()> {
    let mut map = serde_json::Map::new();
    map.insert("path".into(), serde_json::Value::String(choice.path.to_string_lossy().into_owned()));
    if let Some(prev) = &choice.previous {
        map.insert("previous".into(), serde_json::Value::String(prev.to_string_lossy().into_owned()));
    }
    let bytes = serde_json::to_vec_pretty(&serde_json::Value::Object(map)).map_err(io::Error::other)?;
    write_atomic(file, &bytes)
}

/// Removes `file` if present.
pub fn clear_at(file: &Path) -> io::Result<()> {
    match fs::remove_file(file) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Resolves whether a configured choice is currently offline / unavailable.
/// Returns `Some(missing_path)` if `choice` points to a non-default folder
/// whose `.kiri-storage` marker is missing (for example an unplugged drive).
pub fn unavailable_for(choice: Option<&Choice>, default: &Path) -> Option<PathBuf> {
    let c = choice?;
    if same_path(&c.path, default) || has_marker(&c.path) {
        None
    } else {
        Some(c.path.clone())
    }
}

/// Case-insensitive normalized comparison suitable for Windows paths.
pub fn same_path(a: &Path, b: &Path) -> bool {
    norm_key(a) == norm_key(b)
}

/// Whether `child` is inside `parent` (strictly or equal), case-insensitively.
pub fn is_within(child: &Path, parent: &Path) -> bool {
    let c = norm_key(child);
    let p = norm_key(parent);
    if c == p {
        return true;
    }
    let prefix = if p.ends_with('/') { p } else { format!("{p}/") };
    c.starts_with(&prefix)
}

fn norm_key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let s = s.trim_end_matches('/');
    // Preserve root drive like "c:" -> "c:/"
    if s.len() == 2 && s.as_bytes()[1] == b':' {
        format!("{}/", s.to_ascii_lowercase())
    } else {
        s.to_ascii_lowercase()
    }
}

/// Whether `raw` is an absolute local Windows drive path (`C:\...`),
/// rejecting relative paths, parent traversal (`..`), and UNC shares (`\\...`).
pub fn is_local_windows_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.starts_with(r"\\") || s.starts_with("//") {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    !s.split(['\\', '/']).any(|seg| seg == "..")
}

/// Filesystems that cannot reliably hold a WSL 2 `ext4.vhdx`.
pub fn refused_fs(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    matches!(n.as_str(), "fat" | "fat32" | "exfat" | "msdos" | "vfat")
}

/// Margin kept free beside the data: 10% plus 1 GB.
pub fn headroom(bytes: u64) -> u64 {
    bytes / 10 + 1_000_000_000
}

/// Persisted non-compactable VHDX + ext4 metadata floor (`<root>/vhdx-overhead`),
/// measured right after `fstrim` + VHDX compaction so WSL2's VHDX header/BAT and
/// allocated ext4 metadata aren't repeatedly advertised as reclaimable space.
pub const VHDX_OVERHEAD_FILE: &str = "vhdx-overhead";

/// Reclaimable bytes below 64 MiB are reported as 0 to avoid prompting
/// pointless VHDX compaction over filesystem slack.
pub const RECLAIM_THRESHOLD: u64 = 64 << 20;

/// Effective bytes occupied inside `ext4.vhdx`, adding the measured post-compact
/// metadata floor (`recorded_overhead`, clamped downward if blocks were reused)
/// without guessing from WSL's 1 TB virtual capacity on an uncompacted dynamic VHDX.
pub fn effective_vhdx_in_use(
    disk_host: Option<u64>,
    raw_in_use: Option<u64>,
    recorded_overhead: Option<u64>,
) -> (Option<u64>, Option<u64>) {
    let Some(raw) = raw_in_use else {
        return (None, None);
    };
    let Some(saved) = recorded_overhead else {
        return (Some(raw), None);
    };
    let overhead = match disk_host {
        Some(host) => saved.min(host.saturating_sub(raw)),
        None => saved,
    };
    let clamped = (overhead < saved).then_some(overhead);
    (Some(raw.saturating_add(overhead)), clamped)
}

pub fn read_vhdx_overhead(root: &Path) -> Option<u64> {
    fs::read_to_string(root.join(VHDX_OVERHEAD_FILE)).ok()?.trim().parse::<u64>().ok()
}

pub fn write_vhdx_overhead(root: &Path, bytes: u64) {
    let path = root.join(VHDX_OVERHEAD_FILE);
    let tmp = root.join("vhdx-overhead.tmp");
    if fs::write(&tmp, format!("{bytes}\n")).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
}

/// Reclaimable bytes from host `ext4.vhdx` allocated size vs in-use bytes
/// inside WSL, applying [`RECLAIM_THRESHOLD`].
pub fn reclaimable_bytes(disk_host: Option<u64>, disk_in_use: Option<u64>) -> Option<u64> {
    let diff = disk_host?.saturating_sub(disk_in_use?);
    Some(if diff > RECLAIM_THRESHOLD { diff } else { 0 })
}

/// Message surfaced when the user declines Windows' UAC elevation prompt (or
/// elevation cannot be acquired) while compacting `ext4.vhdx`.
pub(crate) const UAC_COMPACT_REQUIRED: &str = "Administrator approval is required to compact ext4.vhdx";

/// Poll budget (24 * 250 ms = 6 s) after `wsl --terminate <distro>` before
/// escalating to `wsl --shutdown`.
pub(crate) const VHDX_TERMINATE_WAIT_POLLS: usize = 24;

/// Additional poll budget (16 * 250 ms = 4 s) after `wsl --shutdown`.
pub(crate) const VHDX_SHUTDOWN_WAIT_POLLS: usize = 16;

/// Delay between exclusive-open probes while waiting for `vmwp.exe` to release `ext4.vhdx`.
pub(crate) const VHDX_LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);

/// Builds the `diskpart.exe /s` script that compacts an offline `ext4.vhdx`.
pub(crate) fn diskpart_compact_script(vhdx: &Path) -> io::Result<String> {
    let s = vhdx.to_string_lossy();
    if s.is_empty() || s.contains(['"', '\r', '\n', '\0']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid VHDX path: {}", vhdx.display())));
    }
    Ok(format!(
        "select vdisk file=\"{s}\"\r\nattach vdisk readonly\r\ncompact vdisk\r\ndetach vdisk\r\n"
    ))
}

/// Builds a best-effort `diskpart.exe /s` script to detach a VHDX if an earlier
/// `compact vdisk` aborted after `attach vdisk readonly`.
pub(crate) fn diskpart_detach_script(vhdx: &Path) -> io::Result<String> {
    let s = vhdx.to_string_lossy();
    if s.is_empty() || s.contains(['"', '\r', '\n', '\0']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("invalid VHDX path: {}", vhdx.display())));
    }
    Ok(format!("select vdisk file=\"{s}\"\r\ndetach vdisk\r\n"))
}

/// Whether `raw` is Win32 `ERROR_CANCELLED` (`1223`), returned by `ShellExecuteExW("runas")`
/// when the user declines the UAC prompt.
pub(crate) fn is_uac_cancelled_os_error(raw: Option<i32>) -> bool {
    matches!(raw, Some(1223))
}

/// Extracts the actionable error line from UTF-8 compaction error output,
/// stripping DiskPart's banner and earlier step success lines.
pub(crate) fn extract_compact_error(raw: &str, exit_code: u32) -> String {
    let cleaned = raw.trim_start_matches('\u{feff}');
    let all: Vec<&str> = cleaned.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let mut start = 0usize;
    if all.first().is_some_and(|l| l.to_ascii_lowercase().starts_with("microsoft diskpart")) {
        start = 1;
        if all.get(start).is_some_and(|l| l.to_ascii_lowercase().contains("microsoft")) {
            start += 1;
            if all.get(start).is_some_and(|l| l.contains(':') || l.contains('：')) {
                start += 1;
            }
        }
    }
    let body: Vec<&str> = all[start..]
        .iter()
        .copied()
        .filter(|l| !l.to_ascii_lowercase().starts_with("leaving diskpart"))
        .collect();
    for (idx, line) in body.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let looks_header_colon = line.ends_with(':') || line.ends_with('：');
        let looks_error_word = lower.contains("error")
            || lower.contains("fehler")
            || lower.contains("erreur")
            || lower.contains("errore")
            || lower.contains("failed");
        if looks_header_colon {
            if let Some(next) = body.get(idx + 1) {
                return format!("{line} {next}");
            }
            return (*line).to_owned();
        }
        if looks_error_word {
            return (*line).to_owned();
        }
    }
    if let Some(last) = body.iter().rev().find(|l| {
        let is_pct = l.chars().next().is_some_and(|c| c.is_ascii_digit()) && l.contains('0');
        !is_pct
    }) {
        return (**last).to_owned();
    }
    format!("diskpart compact failed (exit code {exit_code})")
}

/// Maps process start / exit outcomes from elevated compaction into a clean `io::Result<()>`.
pub(crate) fn classify_compact_result(res: io::Result<u32>, err_text: &str) -> io::Result<()> {
    match res {
        Ok(0) => Ok(()),
        Ok(1223) => Err(io::Error::new(io::ErrorKind::PermissionDenied, UAC_COMPACT_REQUIRED)),
        Err(e) if is_uac_cancelled_os_error(e.raw_os_error()) || e.raw_os_error() == Some(740) => {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, UAC_COMPACT_REQUIRED))
        }
        Ok(code) => Err(io::Error::other(extract_compact_error(err_text, code))),
        Err(e) => Err(e),
    }
}

/// Polls until `ext4.vhdx` is openable with exclusive read+write access after
/// `wsl --terminate`, running `shutdown_wsl` (`wsl --shutdown`) only if the VHDX
/// remains locked by `vmwp.exe` across the initial poll window.
pub(crate) fn wait_for_vhdx_unlock(
    mut is_unlocked: impl FnMut() -> bool,
    mut sleep: impl FnMut(std::time::Duration),
    shutdown_wsl: impl FnOnce(),
) -> bool {
    for i in 0..=VHDX_TERMINATE_WAIT_POLLS {
        if is_unlocked() {
            return true;
        }
        if i < VHDX_TERMINATE_WAIT_POLLS {
            sleep(VHDX_LOCK_POLL_INTERVAL);
        }
    }
    shutdown_wsl();
    for i in 0..=VHDX_SHUTDOWN_WAIT_POLLS {
        if is_unlocked() {
            return true;
        }
        if i < VHDX_SHUTDOWN_WAIT_POLLS {
            sleep(VHDX_LOCK_POLL_INTERVAL);
        }
    }
    false
}

fn format_gb(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / 1e9)
}

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Coordinates concurrent storage operations (`active`) separately from whether
/// `\\.\pipe\kiri` and the host relay must block connections (`pipe_blocked`).
///
/// `active` stays `true` across the entire `run_move` flow (`stopping` ->
/// `copying` -> `switching` -> `restarting` -> container restarts) to prevent
/// overlapping moves/resets/reclaims and keep Settings -> Storage progress
/// visible. `pipe_blocked` is `true` ONLY while WSL is terminated and
/// `ext4.vhdx` is being moved/imported/compacted, remaining `false` while
/// `stopping` queries/stops containers and being cleared right before
/// `restarting` calls `ensure_daemon()` so `kiri-win`'s own health check on
/// `\\.\pipe\kiri` is never refused.
#[derive(Debug, Default)]
pub struct MoveGate {
    active: AtomicBool,
    pipe_blocked: AtomicBool,
}

impl MoveGate {
    pub const fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            pipe_blocked: AtomicBool::new(false),
        }
    }

    pub fn begin_move(&self) -> bool {
        !self.active.swap(true, Ordering::SeqCst)
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn is_pipe_blocked(&self) -> bool {
        self.pipe_blocked.load(Ordering::SeqCst)
    }

    pub fn block_pipe(&self) -> PipeBlockGuard<'_> {
        self.pipe_blocked.store(true, Ordering::SeqCst);
        PipeBlockGuard { gate: self, active: true }
    }

    pub fn finish_move(&self) {
        self.pipe_blocked.store(false, Ordering::SeqCst);
        self.active.store(false, Ordering::SeqCst);
    }
}

/// RAII guard keeping `pipe_blocked` set while WSL/VHDX is offline and clearing
/// it on `release()` or early error return before `ensure_daemon()` runs.
#[derive(Debug)]
pub struct PipeBlockGuard<'a> {
    gate: &'a MoveGate,
    active: bool,
}

impl PipeBlockGuard<'_> {
    pub fn release(mut self) {
        self.active = false;
        self.gate.pipe_blocked.store(false, Ordering::SeqCst);
    }
}

impl Drop for PipeBlockGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.gate.pipe_blocked.store(false, Ordering::SeqCst);
        }
    }
}

/// Checks that Kiri can write at `dir`. When the chosen target directory does
/// not exist yet (`creates_subdir == true`), `dir` may be a Windows drive root
/// such as `C:\` whose default NTFS ACL grants non-elevated users
/// `FILE_ADD_SUBDIRECTORY` (`CreateDirectory`) without root-level `FILE_ADD_FILE`
/// (`CreateFile`), so probe creating a temporary subdirectory and a file inside
/// it rather than creating a loose file directly in `dir`.
pub fn probe_writable_in(dir: &Path, creates_subdir: bool) -> io::Result<()> {
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!(".kiri-probe-{}-{seq}", std::process::id());
    if creates_subdir {
        let probe_dir = dir.join(name);
        fs::create_dir(&probe_dir)?;
        let probe_file = probe_dir.join("probe");
        let res = (|| {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&probe_file)?;
            io::Write::write_all(&mut f, b"kiri")?;
            f.sync_all()
        })();
        let _ = fs::remove_file(&probe_file);
        let _ = fs::remove_dir(&probe_dir);
        res
    } else {
        let probe = dir.join(name);
        let res = (|| {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&probe)?;
            io::Write::write_all(&mut f, b"kiri")?;
            f.sync_all()
        })();
        let _ = fs::remove_file(&probe);
        res
    }
}

/// Pure validation helper shared between Windows production code and host tests.
pub fn validate_target(
    current: &Path,
    target_raw: &str,
    used_bytes: u64,
    copy: bool,
    fs_type: impl FnOnce(&Path) -> io::Result<String>,
    free_bytes: impl FnOnce(&Path) -> io::Result<u64>,
    probe_write: impl FnOnce(&Path, bool) -> io::Result<()>,
) -> Result<Checked, String> {
    validate_target_with_near(current, target_raw, used_bytes, copy, |t| t.ancestors().find(|p| p.is_dir()), fs_type, free_bytes, probe_write)
}

#[allow(clippy::too_many_arguments)]
fn validate_target_with_near(
    current: &Path,
    target_raw: &str,
    used_bytes: u64,
    copy: bool,
    find_near: impl FnOnce(&Path) -> Option<&Path>,
    fs_type: impl FnOnce(&Path) -> io::Result<String>,
    free_bytes: impl FnOnce(&Path) -> io::Result<u64>,
    probe_write: impl FnOnce(&Path, bool) -> io::Result<()>,
) -> Result<Checked, String> {
    let trimmed = target_raw.trim();
    if !is_local_windows_path(trimmed) {
        return Err(format!("{trimmed} isn't a local drive path: choose a folder on a local drive (for example D:\\Kiri)"));
    }
    let target = PathBuf::from(trimmed);
    if same_path(current, &target) {
        return Err(format!("Kiri's data is already in {}", target.display()));
    }
    if is_within(&target, current) {
        return Err(format!("{} is inside Kiri's data folder {}: choose a folder outside it", target.display(), current.display()));
    }
    if is_within(current, &target) {
        return Err(format!("Kiri's data folder {} is inside {}: choose another folder", current.display(), target.display()));
    }
    let mut replaces = false;
    if target.symlink_metadata().is_ok() {
        if !target.is_dir() {
            return Err(format!("{} isn't a folder", target.display()));
        }
        let others = fs::read_dir(&target)
            .map_err(|e| format!("{}: {e}", target.display()))?
            .flatten()
            .any(|e| {
                let name = e.file_name();
                !IGNORED.iter().any(|n| name.eq_ignore_ascii_case(n))
            });
        if has_marker(&target) {
            replaces = others;
        } else if others {
            return Err(format!("{} isn't empty and doesn't hold Kiri's data: choose an empty folder, or make a new one", target.display()));
        }
    }
    let near = find_near(&target).ok_or_else(|| format!("{} isn't on any connected drive", target.display()))?;
    let fs = fs_type(near).map_err(|e| format!("{}: {e}", near.display()))?;
    if refused_fs(&fs) {
        return Err(format!("{} is on a {fs} drive, which can't hold Kiri's WSL disk: choose a folder on an NTFS drive", target.display()));
    }
    let creates_subdir = !same_path(&target, near);
    probe_write(near, creates_subdir).map_err(|e| format!("Kiri can't write in {}: {e}", near.display()))?;
    let needed = if copy { used_bytes + headroom(used_bytes) } else { headroom(0) };
    let free = free_bytes(near).map_err(|e| format!("{}: {e}", near.display()))?;
    if free < needed {
        return Err(format!("{} has {} free, and Kiri's data needs {} there", near.display(), format_gb(free), format_gb(needed)));
    }
    Ok(Checked { needed, free, replaces })
}

#[cfg(windows)]
mod imp {
    use super::*;
    use serde_json::{Value, json};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::sync::{Mutex, PoisonError};

    use crate::engine::{Cmd, emit, notice, send, tr, trf};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[derive(Default)]
    struct Moving {
        to: Option<PathBuf>,
        phase: &'static str,
        done: u64,
        total: u64,
        error: Option<String>,
    }

    static MOVE: Mutex<Moving> = Mutex::new(Moving { to: None, phase: "", done: 0, total: 0, error: None });
    static GATE: MoveGate = MoveGate::new();
    static RECLAIMING: AtomicBool = AtomicBool::new(false);

    fn state() -> std::sync::MutexGuard<'static, Moving> {
        MOVE.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `\\.\pipe\kiri` and the host relay must currently refuse/defer
    /// connections because WSL is stopped and `ext4.vhdx` is moving or compacting.
    pub fn moving() -> bool {
        GATE.is_pipe_blocked()
    }

    fn vhdx_allocated(path: &Path) -> Option<u64> {
        use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR};
        use windows_sys::Win32::Storage::FileSystem::GetCompressedFileSizeW;
        if !path.is_file() {
            return None;
        }
        let w = wide(path);
        let mut high = 0u32;
        // SAFETY: `w` is NUL-terminated UTF-16 and `high` is a valid out pointer.
        let low = unsafe { GetCompressedFileSizeW(w.as_ptr(), &mut high) };
        if low == u32::MAX && unsafe { GetLastError() } != NO_ERROR {
            return fs::metadata(path).ok().map(|m| m.len());
        }
        Some(((high as u64) << 32) | (low as u64))
    }

    fn wsl_disk_usage() -> (Option<u64>, Option<u64>) {
        if !crate::client::alive_quick() {
            return (None, None);
        }
        let Ok(v) = crate::client::get_quick("/kiri/storage") else {
            return (None, None);
        };
        (v["fs_in_use"].as_u64(), v["fs_capacity"].as_u64())
    }

    fn config_path() -> PathBuf {
        crate::setup::dir().join(FILE)
    }

    fn distro_name() -> String {
        crate::engine::distro().unwrap_or_else(|| crate::setup::KIRI_DISTRO.to_owned())
    }

    pub fn default_root() -> PathBuf {
        crate::setup::dir().join("wsl").join(distro_name())
    }

    pub fn read() -> Option<Choice> {
        read_at(&config_path()).ok().flatten()
    }

    /// Returns `Some(missing_path)` if `storage.json` configures a custom
    /// folder whose drive is currently offline / marker is missing.
    pub fn unavailable() -> Option<PathBuf> {
        let choice = read();
        unavailable_for(choice.as_ref(), &default_root())
    }

    pub fn unavailable_message(missing: &Path) -> String {
        format!("Kiri's data folder {} isn't available: connect its drive, or choose Settings → Storage → Reset to default", missing.display())
    }

    fn current_root() -> PathBuf {
        read().map(|c| c.path).unwrap_or_else(default_root)
    }

    pub fn current_vhdx() -> PathBuf {
        current_root().join("ext4.vhdx")
    }

    fn dir_size(dir: &Path) -> u64 {
        let Ok(entries) = fs::read_dir(dir) else { return 0 };
        let mut total = 0u64;
        for e in entries.flatten() {
            let Ok(m) = e.metadata() else { continue };
            if m.is_file() {
                total = total.saturating_add(m.len());
            } else if m.is_dir() {
                total = total.saturating_add(dir_size(&e.path()));
            }
        }
        total
    }

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn free_space(dir: &Path) -> io::Result<u64> {
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
        let w = wide(dir);
        let mut avail = 0u64;
        // SAFETY: `w` is NUL-terminated UTF-16 and `avail` is a valid out pointer.
        if unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, std::ptr::null_mut(), std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(avail)
    }

    fn fs_name(dir: &Path) -> io::Result<String> {
        use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
        let w = wide(dir);
        let mut root = [0u16; 260];
        // SAFETY: valid UTF-16 path and output buffer of length 260.
        if unsafe { GetVolumePathNameW(w.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut fs_buf = [0u16; 64];
        // SAFETY: `root` is NUL-terminated; `fs_buf` receives the filesystem name.
        if unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let end = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
        Ok(String::from_utf16_lossy(&fs_buf[..end]))
    }

    fn probe_writable(dir: &Path, creates_subdir: bool) -> io::Result<()> {
        probe_writable_in(dir, creates_subdir)
    }

    pub fn report() -> Value {
        let default = default_root();
        let choice = read();
        let missing = unavailable_for(choice.as_ref(), &default);
        let is_missing = missing.is_some();
        let root = missing.unwrap_or_else(|| choice.as_ref().map(|c| c.path.clone()).unwrap_or_else(|| default.clone()));
        let custom = !same_path(&root, &default);
        let old = choice.and_then(|c| c.previous).filter(|p| !same_path(p, &root) && p.is_dir());
        let active = GATE.is_active();
        let m = state();
        let near = root.ancestors().find(|p| p.is_dir());
        let (disk_host, disk_in_use, disk_limit, reclaimable) = if !is_missing && !active {
            let host = vhdx_allocated(&root.join("ext4.vhdx"));
            let (raw_in_use, limit) = wsl_disk_usage();
            let recorded = read_vhdx_overhead(&root);
            let (in_use, clamped) = effective_vhdx_in_use(host, raw_in_use, recorded);
            if let Some(updated) = clamped {
                write_vhdx_overhead(&root, updated);
            }
            let rec = reclaimable_bytes(host, in_use);
            (host, in_use, limit, rec)
        } else {
            (None, None, None, None)
        };
        json!({
            "type": "storage",
            "path": root,
            "default": default,
            "custom": custom,
            "env": false,
            "state": if is_missing { "unavailable" } else if active { "moving" } else { "ok" },
            "used": (!is_missing && !active).then(|| dir_size(&root)),
            "free": if is_missing { None } else { near.and_then(|p| free_space(p).ok()) },
            "fs": if is_missing { None } else { near.and_then(|p| fs_name(p).ok()) },
            "disk_host": disk_host,
            "disk_in_use": disk_in_use,
            "disk_limit": disk_limit,
            "reclaimable": reclaimable,
            "moving": m.to.as_ref().filter(|_| active).map(|to| json!({"to": to, "phase": m.phase, "done": m.done, "total": m.total})),
            "error": m.error,
            "old": old,
        })
    }

    pub fn emit_report() {
        emit(report().to_string());
    }

    pub fn check_and_emit(path: Option<String>, fresh: bool, reset: bool) {
        let default = default_root();
        let current = current_root();
        let target_str = match path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => p.to_owned(),
            None => default.to_string_lossy().into_owned(),
        };
        let is_unavail = unavailable().is_some();
        let used = if is_unavail || fresh { 0 } else { dir_size(&current) };
        match validate_target(&current, &target_str, used, !is_unavail && !fresh, fs_name, free_space, probe_writable) {
            Ok(c) => emit(json!({"type": "storagecheck", "path": target_str, "needed": c.needed, "free": c.free, "replaces": c.replaces, "reset": reset}).to_string()),
            Err(e) => emit(json!({"type": "storagecheck", "path": target_str, "error": e, "reset": reset}).to_string()),
        }
    }

    fn wsl_run(args: &[&std::ffi::OsStr]) -> io::Result<String> {
        let mut cmd = crate::win::tool("wsl.exe");
        cmd.creation_flags(CREATE_NO_WINDOW).args(args);
        let out = cmd.output()?;
        let text = crate::setup::wsl_output(&out.stdout, &out.stderr);
        if out.status.success() {
            Ok(text)
        } else {
            let line = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("wsl.exe failed");
            Err(io::Error::other(line.to_owned()))
        }
    }

    fn set_phase(phase: &'static str, done: u64, total: u64) {
        {
            let mut m = state();
            m.phase = phase;
            m.done = done;
            m.total = total;
        }
        emit_report();
    }

    pub fn start_move(path: Option<String>, fresh: bool) {
        crate::win::spawn_logged("kiri-storage-move", move || run_move(path, fresh));
    }

    fn run_move(path: Option<String>, fresh: bool) {
        let default = default_root();
        let current = current_root();
        let distro = distro_name();
        let target_str = match path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => p.to_owned(),
            None => default.to_string_lossy().into_owned(),
        };
        let is_unavail = unavailable().is_some();
        let used = if is_unavail || fresh { 0 } else { dir_size(&current) };
        if let Err(e) = validate_target(&current, &target_str, used, !is_unavail && !fresh, fs_name, free_space, probe_writable) {
            emit(notice("error", &e));
            emit_report();
            return;
        }
        if RECLAIMING.load(Ordering::SeqCst) {
            emit(notice("error", &tr("Disk reclaim is already running")));
            return;
        }
        let target = PathBuf::from(&target_str);
        if !GATE.begin_move() {
            emit(notice("error", &tr("Kiri's data is moving already")));
            return;
        }
        if RECLAIMING.load(Ordering::SeqCst) {
            GATE.finish_move();
            emit(notice("error", &tr("Disk reclaim is already running")));
            return;
        }
        let was_stopped = crate::serve::is_stopped();
        *state() = Moving { to: Some(target.clone()), phase: "stopping", done: 0, total: used, error: None };
        emit_report();

        let result = (|| -> io::Result<Vec<String>> {
            // Query running containers and park the daemon (`POST /kiri/sleep`,
            // NOT `POST /kiri/stop` which marks Kiri permanently stopped on
            // both the daemon and `serve.rs`'s `on_external_stop` gate) BEFORE
            // blocking `\\.\pipe\kiri`.
            let running = if !was_stopped && !is_unavail && crate::client::alive_quick() {
                let list = crate::client::get_quick("/containers/json").ok();
                let ids: Vec<String> = list
                    .as_ref()
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|c| c["Id"].as_str().map(str::to_owned)).collect())
                    .unwrap_or_default();
                let _ = crate::client::request("POST", "/kiri/sleep", None);
                ids
            } else {
                Vec::new()
            };
            let pipe_guard = GATE.block_pipe();
            crate::serve::renew_bridge();
            let _ = wsl_run(&[std::ffi::OsStr::new("--terminate"), std::ffi::OsStr::new(&distro)]);
            fs::create_dir_all(&target)?;

            if is_unavail || fresh {
                set_phase("switching", 0, 0);
                // Switching to a fresh store on Kiri Linux: verify bundle before touching WSL.
                let tar = crate::setup::verified("kiri-linux.tar.gz")?;
                let _ = wsl_run(&[std::ffi::OsStr::new("--unregister"), std::ffi::OsStr::new(&distro)]);
                wsl_run(&[
                    std::ffi::OsStr::new("--import"),
                    std::ffi::OsStr::new(&distro),
                    target.as_os_str(),
                    tar.as_os_str(),
                    std::ffi::OsStr::new("--version"),
                    std::ffi::OsStr::new("2"),
                ])?;
            } else {
                set_phase("copying", 0, used);
                move_distro(&distro, &current, &target)?;
            }

            set_phase("switching", 0, 0);
            write_marker(&target)?;
            if same_path(&target, &default) {
                clear_at(&config_path())?;
            } else {
                write_at(&config_path(), &Choice { path: target.clone(), previous: None })?;
            }

            // Unblock `\\.\pipe\kiri` and the host relay BEFORE restarting the
            // engine (`GATE.is_active()` stays true for concurrency & UI state),
            // so `ensure_daemon()` -> `client::wait_alive()` can reach the new
            // daemon over the pipe.
            pipe_guard.release();
            if !was_stopped {
                set_phase("restarting", 0, 0);
                crate::serve::renew_bridge();
                crate::engine::ensure_daemon()?;
            }
            Ok(if was_stopped || fresh || is_unavail { Vec::new() } else { running })
        })();

        match result {
            Ok(running) => {
                for id in &running {
                    let _ = crate::client::request("POST", &format!("/containers/{id}/start"), None);
                }
                {
                    let mut m = state();
                    m.to = None;
                    m.phase = "";
                    m.error = None;
                }
                GATE.finish_move();
                emit(notice("ok", &trf("Kiri's data moved to {path}", &[("path", &target.display().to_string())])));
                emit_report();
                send(Cmd::Refresh);
            }
            Err(e) => {
                crate::serve::log(&format!("storage move failed: {e}"));
                {
                    let mut m = state();
                    m.to = None;
                    m.phase = "";
                    m.error = Some(e.to_string());
                }
                GATE.finish_move();
                if !was_stopped {
                    let _ = crate::engine::ensure_daemon();
                }
                emit(notice("error", &e.to_string()));
                emit_report();
            }
        }
    }

    /// Moves WSL distro `distro` from `old_dir` to `target`. Tries native
    /// `wsl --manage <distro> --move <target>` first, then falls back to
    /// `--export` -> `--unregister` -> `--import` with rollback on failure.
    fn move_distro(distro: &str, old_dir: &Path, target: &Path) -> io::Result<()> {
        let managed = wsl_run(&[
            std::ffi::OsStr::new("--manage"),
            std::ffi::OsStr::new(distro),
            std::ffi::OsStr::new("--move"),
            target.as_os_str(),
        ]);
        if managed.is_ok() {
            return Ok(());
        }
        // Fallback: export into staging folder inside target, unregister, import.
        let staging = target.join(MOVING);
        let _ = fs::remove_dir_all(&staging);
        fs::create_dir_all(&staging)?;
        let vhd_file = staging.join("distro.vhdx");
        let tar_file = staging.join("distro.tar");
        let (archive, is_vhd) = match wsl_run(&[
            std::ffi::OsStr::new("--export"),
            std::ffi::OsStr::new(distro),
            vhd_file.as_os_str(),
            std::ffi::OsStr::new("--vhd"),
        ]) {
            Ok(_) if vhd_file.is_file() && fs::metadata(&vhd_file).is_ok_and(|m| m.len() > 0) => (vhd_file, true),
            _ => {
                let _ = fs::remove_file(&vhd_file);
                if let Err(e) = wsl_run(&[std::ffi::OsStr::new("--export"), std::ffi::OsStr::new(distro), tar_file.as_os_str()]) {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(e);
                }
                if !tar_file.is_file() || fs::metadata(&tar_file).is_ok_and(|m| m.len() == 0) {
                    let _ = fs::remove_dir_all(&staging);
                    return Err(io::Error::other("WSL export produced an empty archive"));
                }
                (tar_file, false)
            }
        };
        if let Err(e) = wsl_run(&[std::ffi::OsStr::new("--unregister"), std::ffi::OsStr::new(distro)]) {
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        let import_to = |dest: &Path| {
            let mut args: Vec<&std::ffi::OsStr> = vec![
                std::ffi::OsStr::new("--import"),
                std::ffi::OsStr::new(distro),
                dest.as_os_str(),
                archive.as_os_str(),
                std::ffi::OsStr::new("--version"),
                std::ffi::OsStr::new("2"),
            ];
            if is_vhd {
                args.push(std::ffi::OsStr::new("--vhd"));
            }
            wsl_run(&args)
        };
        if let Err(e) = import_to(target) {
            // Roll back: restore the distro at its original folder before deleting staging.
            let _ = fs::create_dir_all(old_dir);
            let _ = import_to(old_dir);
            let _ = fs::remove_dir_all(&staging);
            return Err(e);
        }
        let _ = fs::remove_dir_all(&staging);
        Ok(())
    }

    pub fn retry() {
        crate::win::spawn_logged("kiri-storage-retry", || {
            if let Some(missing) = unavailable() {
                emit(notice("error", &unavailable_message(&missing)));
                emit_report();
                return;
            }
            crate::serve::renew_bridge();
            match crate::engine::ensure_daemon() {
                Ok(()) => {
                    emit(notice("ok", &tr("Storage is available again")));
                    emit_report();
                    send(Cmd::Refresh);
                }
                Err(e) => {
                    emit(notice("error", &e.to_string()));
                    emit_report();
                }
            }
        });
    }

    pub fn reset() {
        if unavailable().is_some() {
            start_move(None, true);
        } else {
            start_move(None, false);
        }
    }

    pub fn remove_old() {
        crate::win::spawn_logged("kiri-storage-rmold", || {
            if GATE.is_active() {
                emit(notice("error", &tr("Kiri's data is moving already")));
                return;
            }
            let Some(mut choice) = read() else { return };
            let Some(old) = choice.previous.clone() else { return };
            let current = current_root();
            if same_path(&old, &current) || is_within(&old, &current) || is_within(&current, &old) {
                emit(notice("error", &format!("{} holds Kiri's data now", old.display())));
                return;
            }
            if old.exists() {
                if !has_marker(&old) {
                    emit(notice("error", &format!("{} doesn't look like Kiri's old data; remove it yourself if you're sure", old.display())));
                    return;
                }
                if let Err(e) = fs::remove_dir_all(&old) {
                    emit(notice("error", &format!("{}: {e}", old.display())));
                    return;
                }
            }
            choice.previous = None;
            let _ = if same_path(&choice.path, &default_root()) { clear_at(&config_path()) } else { write_at(&config_path(), &choice) };
            emit(notice("ok", &tr("Old data removed")));
            emit_report();
        });
    }

    pub(super) fn vhdx_exclusively_unlocked(vhdx: &Path) -> bool {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(vhdx)
            .is_ok()
    }

    fn oem_encode(s: &str) -> Vec<u8> {
        use windows_sys::Win32::Globalization::{GetOEMCP, WideCharToMultiByte};
        let wide: Vec<u16> = s.encode_utf16().collect();
        if wide.is_empty() {
            return Vec::new();
        }
        // SAFETY: `wide` is valid UTF-16; the first call queries the required byte length.
        unsafe {
            let cp = GetOEMCP();
            let len = WideCharToMultiByte(cp, 0, wide.as_ptr(), wide.len() as i32, std::ptr::null_mut(), 0, std::ptr::null(), std::ptr::null_mut());
            if len <= 0 {
                return s.as_bytes().to_vec();
            }
            let mut out = vec![0u8; len as usize];
            let written = WideCharToMultiByte(cp, 0, wide.as_ptr(), wide.len() as i32, out.as_mut_ptr(), len, std::ptr::null(), std::ptr::null_mut());
            if written <= 0 {
                return s.as_bytes().to_vec();
            }
            out.truncate(written as usize);
            out
        }
    }

    fn oem_decode(bytes: &[u8]) -> String {
        use windows_sys::Win32::Globalization::{GetOEMCP, MultiByteToWideChar};
        if bytes.is_empty() {
            return String::new();
        }
        // SAFETY: `bytes` is a valid slice; the first call queries the UTF-16 code unit count.
        unsafe {
            let cp = GetOEMCP();
            let len = MultiByteToWideChar(cp, 0, bytes.as_ptr(), bytes.len() as i32, std::ptr::null_mut(), 0);
            if len <= 0 {
                return String::from_utf8_lossy(bytes).into_owned();
            }
            let mut wide = vec![0u16; len as usize];
            let written = MultiByteToWideChar(cp, 0, bytes.as_ptr(), bytes.len() as i32, wide.as_mut_ptr(), len);
            if written <= 0 {
                return String::from_utf8_lossy(bytes).into_owned();
            }
            String::from_utf16_lossy(&wide[..written as usize])
        }
    }

    fn compact_vhdx_diskpart_direct(vhdx: &Path, already_elevated: bool) -> io::Result<()> {
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = crate::setup::dir();
        let _ = fs::create_dir_all(&dir);
        let script = dir.join(format!("compact-dp-{}-{seq}.txt", std::process::id()));
        let content = diskpart_compact_script(vhdx)?;
        fs::write(&script, oem_encode(&content))?;
        let res = if already_elevated {
            let out = crate::win::tool("diskpart.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(std::process::Stdio::null())
                .arg("/s")
                .arg(&script)
                .output();
            let _ = fs::remove_file(&script);
            match out {
                Ok(o) if o.status.success() => Ok(()),
                Ok(o) => {
                    if let Ok(detach_body) = diskpart_detach_script(vhdx) {
                        let detach_file = dir.join(format!("detach-dp-{}-{seq}.txt", std::process::id()));
                        if fs::write(&detach_file, oem_encode(&detach_body)).is_ok() {
                            let _ = crate::win::tool("diskpart.exe")
                                .creation_flags(CREATE_NO_WINDOW)
                                .stdin(std::process::Stdio::null())
                                .arg("/s")
                                .arg(&detach_file)
                                .output();
                            let _ = fs::remove_file(&detach_file);
                        }
                    }
                    let text = format!("{}\n{}", oem_decode(&o.stdout), oem_decode(&o.stderr));
                    let code = o.status.code().unwrap_or(1) as u32;
                    classify_compact_result(Ok(code), &text)
                }
                Err(e) => classify_compact_result(Err(e), ""),
            }
        } else {
            let script_str = script.to_string_lossy().into_owned();
            let code = crate::win::elevated(&crate::win::resolve("diskpart.exe"), &["/s", &script_str]);
            let _ = fs::remove_file(&script);
            if matches!(code, Ok(c) if c != 0 && c != 1223)
                && let Ok(detach_body) = diskpart_detach_script(vhdx)
            {
                let detach_file = dir.join(format!("detach-dp-{}-{seq}.txt", std::process::id()));
                if fs::write(&detach_file, oem_encode(&detach_body)).is_ok() {
                    let detach_str = detach_file.to_string_lossy().into_owned();
                    let _ = crate::win::elevated(&crate::win::resolve("diskpart.exe"), &["/s", &detach_str]);
                    let _ = fs::remove_file(&detach_file);
                }
            }
            classify_compact_result(code, "")
        };
        res
    }

    fn compact_vhdx(vhdx: &Path) -> io::Result<()> {
        let _ = diskpart_compact_script(vhdx)?;
        let already_elevated = crate::win::is_process_elevated();
        let script = match crate::setup::verified("kiri-admin.ps1") {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return compact_vhdx_diskpart_direct(vhdx, already_elevated);
            }
            Err(e) => return Err(e),
        };
        let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = crate::setup::dir();
        fs::create_dir_all(&dir)?;
        let err_file = dir.join(format!("compact-err-{}-{seq}.txt", std::process::id()));
        let _ = fs::remove_file(&err_file);
        let vhdx_str = vhdx.to_string_lossy().into_owned();
        let err_str = err_file.to_string_lossy().into_owned();
        let args = ["-CompactVhdx", "-Vhdx", &vhdx_str, "-ErrorFile", &err_str];
        let run_res: io::Result<u32> = if already_elevated {
            let out = crate::win::tool("powershell.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(std::process::Stdio::null())
                .args(crate::win::PS_FILE)
                .arg(&script)
                .args(args)
                .output();
            match out {
                Ok(o) if o.status.success() => Ok(0),
                Ok(o) => {
                    if !err_file.is_file() {
                        let fallback = format!("{}\n{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
                        let _ = fs::write(&err_file, fallback.trim().as_bytes());
                    }
                    Ok(o.status.code().unwrap_or(1) as u32)
                }
                Err(e) => Err(e),
            }
        } else {
            crate::win::elevated_script(&script, &args)
        };
        let err_text = fs::read_to_string(&err_file).unwrap_or_default();
        let _ = fs::remove_file(&err_file);
        classify_compact_result(run_res, &err_text)
    }

    /// Reclaims unused space in Kiri's WSL 2 `ext4.vhdx` via `fstrim` + sparse
    /// mode or offline VHDX compact, restarting the engine and previously
    /// running containers if offline compaction was needed.
    pub fn reclaim() {
        crate::win::spawn_logged("kiri-storage-reclaim", || {
                if GATE.is_active() {
                    emit(json!({"type": "storagereclaimed", "error": tr("Kiri's data is moving already")}).to_string());
                    return;
                }
                if RECLAIMING.swap(true, Ordering::SeqCst) {
                    emit(json!({"type": "storagereclaimed", "error": tr("Disk reclaim is already running")}).to_string());
                    return;
                }
                struct Guard;
                impl Drop for Guard {
                    fn drop(&mut self) {
                        RECLAIMING.store(false, Ordering::SeqCst);
                    }
                }
                let _guard = Guard;
                if GATE.is_active() {
                    emit(json!({"type": "storagereclaimed", "error": tr("Kiri's data is moving already")}).to_string());
                    return;
                }
                let t0 = std::time::Instant::now();
                let distro = distro_name();
                let vhdx = current_vhdx();
                let before = vhdx_allocated(&vhdx).unwrap_or(0);
                let running: Vec<String> = if crate::client::alive_quick() {
                    crate::client::get_quick("/containers/json")
                        .ok()
                        .and_then(|v| v.as_array().cloned())
                        .map(|a| a.iter().filter_map(|c| c["Id"].as_str().map(str::to_owned)).collect())
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                // 1. Discard freed ext4 blocks inside WSL.
                let _ = wsl_run(&[
                    std::ffi::OsStr::new("-d"),
                    std::ffi::OsStr::new(&distro),
                    std::ffi::OsStr::new("-u"),
                    std::ffi::OsStr::new("root"),
                    std::ffi::OsStr::new("--"),
                    std::ffi::OsStr::new("sh"),
                    std::ffi::OsStr::new("-c"),
                    std::ffi::OsStr::new("fstrim /var/lib/kiri 2>/dev/null || true; fstrim / 2>/dev/null || true"),
                ]);
                // 2. Enable sparse VHDX if WSL supports it (can reclaim immediately).
                let _ = wsl_run(&[
                    std::ffi::OsStr::new("--manage"),
                    std::ffi::OsStr::new(&distro),
                    std::ffi::OsStr::new("--set-sparse"),
                    std::ffi::OsStr::new("true"),
                    std::ffi::OsStr::new("--allow-unsafe"),
                ]);
                let mid = vhdx_allocated(&vhdx).unwrap_or(before);
                let (in_use_before, _) = wsl_disk_usage();
                let still_reclaimable = reclaimable_bytes(Some(mid), in_use_before).unwrap_or(0) > 0 || mid >= before;
                let mut compact_err: Option<String> = None;
                if still_reclaimable && vhdx.is_file() {
                    let was_stopped = crate::serve::is_stopped();
                    if !was_stopped && crate::client::alive_quick() {
                        let _ = crate::client::request("POST", "/kiri/sleep", None);
                    }
                    let pipe_guard = GATE.block_pipe();
                    crate::serve::renew_bridge();
                    let _ = wsl_run(&[std::ffi::OsStr::new("--terminate"), std::ffi::OsStr::new(&distro)]);
                    if !wait_for_vhdx_unlock(
                        || vhdx_exclusively_unlocked(&vhdx),
                        std::thread::sleep,
                        || {
                            crate::serve::log("storage reclaim: ext4.vhdx still held after wsl --terminate; running wsl --shutdown");
                            let _ = wsl_run(&[std::ffi::OsStr::new("--shutdown")]);
                        },
                    ) {
                        crate::serve::log("storage reclaim: ext4.vhdx remained locked after wsl --shutdown wait");
                    }
                    if let Err(e) = compact_vhdx(&vhdx) {
                        crate::serve::log(&format!("storage reclaim compact failed: {e}"));
                        compact_err = Some(e.to_string());
                    }
                    pipe_guard.release();
                    if !was_stopped {
                        crate::serve::renew_bridge();
                        let _ = crate::engine::ensure_daemon();
                        for id in &running {
                            let _ = crate::client::request("POST", &format!("/containers/{id}/start"), None);
                        }
                    }
                }
                let after = vhdx_allocated(&vhdx).unwrap_or(mid);
                let reclaimed = before.saturating_sub(after);
                let elapsed_ms = t0.elapsed().as_millis() as u64;
                let (raw_in_use, _) = wsl_disk_usage();
                if compact_err.is_none()
                    && let (Some(raw), Some(root)) = (raw_in_use, vhdx.parent())
                {
                    write_vhdx_overhead(root, after.saturating_sub(raw));
                }
                let recorded = vhdx.parent().and_then(read_vhdx_overhead);
                let (in_use, _) = effective_vhdx_in_use(Some(after), raw_in_use, recorded);
                if let Some(err) = compact_err && reclaimed == 0 {
                    emit(json!({"type": "storagereclaimed", "error": err}).to_string());
                } else {
                    emit(
                        json!({
                            "type": "storagereclaimed",
                            "before": before,
                            "after": after,
                            "reclaimed": reclaimed,
                            "in_use": in_use,
                            "elapsed_ms": elapsed_ms,
                        })
                        .to_string(),
                    );
                }
                emit_report();
                send(Cmd::Refresh);
            });
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kiri-win-storage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn offline_custom_drive_is_unavailable_and_never_created() {
        let d = scratch("unavail");
        let file = d.join(FILE);
        let default = d.join("wsl/kiri");
        let offline = d.join("external-drive/kiri");
        write_at(&file, &Choice { path: offline.clone(), previous: None }).unwrap();
        assert_eq!(unavailable_for(read_at(&file).unwrap().as_ref(), &default), Some(offline.clone()));
        assert!(!offline.exists(), "offline path must never be created");
        fs::create_dir_all(&offline).unwrap();
        write_marker(&offline).unwrap();
        assert_eq!(unavailable_for(read_at(&file).unwrap().as_ref(), &default), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn no_storage_json_uses_default_without_marker() {
        let d = scratch("default");
        let file = d.join(FILE);
        assert_eq!(read_at(&file).unwrap(), None);
        assert_eq!(unavailable_for(None, &d.join("wsl/kiri")), None);
        assert!(!file.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn validates_windows_paths_case_insensitively_and_refuses_fat_exfat_unc() {
        assert!(is_local_windows_path(r"D:\Kiri"));
        assert!(is_local_windows_path("E:/kiri/data"));
        assert!(!is_local_windows_path(r"\\nas\share\kiri"));
        assert!(!is_local_windows_path(r"relative\kiri"));
        assert!(!is_local_windows_path(r"D:\Kiri\..\Other"));
        assert!(same_path(Path::new(r"C:\Users\Me\Kiri"), Path::new(r"c:\users\me\kiri\")));
        assert!(is_within(Path::new(r"D:\Kiri\sub"), Path::new(r"d:\kiri")));
        assert!(!is_within(Path::new(r"D:\Kiri2"), Path::new(r"d:\kiri")));
        assert!(refused_fs("FAT32") && refused_fs("exFAT") && refused_fs("FAT"));
        assert!(!refused_fs("NTFS") && !refused_fs("ReFS"));
    }

    #[test]
    fn choice_round_trips_atomically_and_clears() {
        let d = scratch("roundtrip");
        let file = d.join(FILE);
        let c = Choice { path: PathBuf::from(r"E:\Kiri"), previous: Some(PathBuf::from(r"C:\Users\u\AppData\Local\Kiri\wsl\kiri")) };
        write_at(&file, &c).unwrap();
        assert_eq!(read_at(&file).unwrap(), Some(c));
        clear_at(&file).unwrap();
        assert_eq!(read_at(&file).unwrap(), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn validate_target_checks_path_fs_space_and_contents() {
        let ok_fs = |_: &Path| Ok("NTFS".to_owned());
        let plenty = |_: &Path| Ok(100_000_000_000u64);
        let writable = |_: &Path, _: bool| Ok(());
        let cur = Path::new(r"C:\Users\u\AppData\Local\Kiri\wsl\kiri");
        assert!(validate_target(cur, r"relative\path", 0, true, ok_fs, plenty, writable).unwrap_err().contains("local drive path"));
        assert!(validate_target(cur, r"\\nas\share\kiri", 0, true, ok_fs, plenty, writable).unwrap_err().contains("local drive path"));
        assert!(validate_target(cur, r"c:\users\u\appdata\local\kiri\wsl\kiri", 0, true, ok_fs, plenty, writable).unwrap_err().contains("already in"));
        assert!(validate_target(cur, r"C:\Users\u\AppData\Local\Kiri\wsl\kiri\sub", 0, true, ok_fs, plenty, writable).unwrap_err().contains("inside Kiri's data folder"));
        assert!(validate_target(cur, r"C:\Users\u\AppData\Local\Kiri", 0, true, ok_fs, plenty, writable).unwrap_err().contains("is inside"));
        assert_eq!(headroom(10_000_000_000), 2_000_000_000);
        assert_eq!(reclaimable_bytes(Some(10_000_000_000), Some(10_000_000_000)), Some(0));
        assert_eq!(reclaimable_bytes(Some(100 + RECLAIM_THRESHOLD), Some(100)), Some(0));
        assert_eq!(reclaimable_bytes(Some(100 + RECLAIM_THRESHOLD + 1), Some(100)), Some(RECLAIM_THRESHOLD + 1));
        assert_eq!(reclaimable_bytes(None, Some(100)), None);
        // On non-Windows hosts a Windows drive path like D:\ has no existing ancestor, so check the error cleanly.
        let r = validate_target(cur, r"D:\Kiri", 5_000_000_000, true, |_| Ok("exFAT".into()), plenty, writable);
        assert!(r.is_err());
        let _ = (Checked { needed: 0, free: 0, replaces: false }, IGNORED, MOVING, format_gb(1_000_000_000));
    }

    #[test]
    fn move_gate_keeps_active_lock_while_unblocking_pipe_for_stop_and_restart() {
        let gate = MoveGate::new();
        assert!(!gate.is_active() && !gate.is_pipe_blocked());

        // 1. Stopping phase: single-flight lock held, pipe stays open so `/containers/json` and `/kiri/sleep` succeed.
        assert!(gate.begin_move());
        assert!(!gate.begin_move(), "concurrent move must be rejected");
        assert!(gate.is_active());
        assert!(!gate.is_pipe_blocked(), "pipe must stay unblocked during pre-stop container query");

        // 2. Copying / switching phase: WSL is terminated, pipe blocked against external clients.
        let guard = gate.block_pipe();
        assert!(gate.is_active() && gate.is_pipe_blocked());

        // 3. Restarting phase: pipe unblocked BEFORE `ensure_daemon()`, while `active` still blocks concurrent moves.
        guard.release();
        assert!(gate.is_active(), "move must remain active while restarting daemon and containers");
        assert!(!gate.is_pipe_blocked(), "pipe must be unblocked so ensure_daemon() wait_alive() succeeds");
        assert!(!gate.begin_move(), "concurrent move must still be rejected during restart");

        gate.finish_move();
        assert!(!gate.is_active() && !gate.is_pipe_blocked());

        // 4. Early error during offline phase: dropping guard unblocks pipe automatically before recovery `ensure_daemon()`.
        assert!(gate.begin_move());
        {
            let _guard = gate.block_pipe();
            assert!(gate.is_pipe_blocked());
        }
        assert!(!gate.is_pipe_blocked(), "dropping PipeBlockGuard on error must unblock pipe");
        assert!(gate.is_active());
        gate.finish_move();
    }

    #[test]
    fn validate_target_and_probe_allow_nonexistent_child_under_drive_root() {
        let cur = Path::new(r"C:\Users\u\AppData\Local\Kiri\wsl\kiri");
        let c_root = Path::new(r"C:\");
        // Windows `C:\` ACL grants non-elevated users `FILE_ADD_SUBDIRECTORY` (`creates_subdir == true`)
        // while denying loose file creation directly in `C:\` (`creates_subdir == false`).
        let win_drive_root_acl = |dir: &Path, creates_subdir: bool| {
            if same_path(dir, c_root) && !creates_subdir {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "Access is denied. (os error 5)"))
            } else {
                Ok(())
            }
        };

        // Non-existent `C:\kiri-custom-storage` has `near = C:\` -> `creates_subdir == true` -> succeeds!
        let checked = validate_target_with_near(
            cur,
            r"C:\kiri-custom-storage",
            2_000_000_000,
            true,
            |_| Some(c_root),
            |_| Ok("NTFS".into()),
            |_| Ok(80_000_000_000),
            win_drive_root_acl,
        )
        .expect("non-existent child folder under C:\\ must pass subdir write probe");
        assert_eq!(checked.needed, 2_000_000_000 + headroom(2_000_000_000));
        assert!(!checked.replaces);

        // Existing folder (`near == target`) -> `creates_subdir == false` -> probes direct file creation.
        let existing = Path::new(r"C:\kiri-existing");
        let saw_direct = std::cell::Cell::new(false);
        validate_target_with_near(
            cur,
            r"C:\kiri-existing",
            0,
            false,
            |_| Some(existing),
            |_| Ok("NTFS".into()),
            |_| Ok(80_000_000_000),
            |_, creates_subdir| {
                saw_direct.set(!creates_subdir);
                Ok(())
            },
        )
        .expect("existing folder must probe direct file write");
        assert!(saw_direct.get());

        // Real filesystem probe_writable_in exercises both modes and leaves zero `.kiri-probe-*` entries behind.
        let d = scratch("probe-modes");
        probe_writable_in(&d, true).expect("subdir probe must succeed");
        probe_writable_in(&d, false).expect("direct file probe must succeed");
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0, "probe must clean up temporary entries");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn vhdx_overhead_floor_prevents_phantom_reclaimable_and_clamps_downward() {
        let d = scratch("vhdx-overhead");
        assert_eq!(read_vhdx_overhead(&d), None);
        // Before first compaction: dynamic VHDX never guesses overhead from 1 TB virtual limit.
        let (eff0, clamp0) = effective_vhdx_in_use(Some(20_000_000_000), Some(15_000_000_000), None);
        assert_eq!((eff0, clamp0), (Some(15_000_000_000), None));
        assert_eq!(reclaimable_bytes(Some(20_000_000_000), eff0), Some(5_000_000_000));

        // After compaction leaves 2.4 GB of non-compactable VHDX + ext4 metadata:
        write_vhdx_overhead(&d, 2_400_000_000);
        assert_eq!(read_vhdx_overhead(&d), Some(2_400_000_000));
        let (eff1, clamp1) = effective_vhdx_in_use(Some(17_400_000_000), Some(15_000_000_000), read_vhdx_overhead(&d));
        assert_eq!((eff1, clamp1), (Some(17_400_000_000), None));
        assert_eq!(reclaimable_bytes(Some(17_400_000_000), eff1), Some(0));

        // If new container files reuse preallocated blocks so host - raw < saved floor, clamp downward.
        let (eff2, clamp2) = effective_vhdx_in_use(Some(17_400_000_000), Some(16_000_000_000), read_vhdx_overhead(&d));
        assert_eq!((eff2, clamp2), (Some(17_400_000_000), Some(1_400_000_000)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn compact_script_and_admin_helper_validate_paths_and_fallback_order() {
        let vhdx = Path::new(r"C:\Users\Müller\AppData\Local\Kiri\wsl\kiri\ext4.vhdx");
        assert_eq!(
            diskpart_compact_script(vhdx).unwrap(),
            "select vdisk file=\"C:\\Users\\Müller\\AppData\\Local\\Kiri\\wsl\\kiri\\ext4.vhdx\"\r\nattach vdisk readonly\r\ncompact vdisk\r\ndetach vdisk\r\n"
        );
        assert_eq!(
            diskpart_detach_script(vhdx).unwrap(),
            "select vdisk file=\"C:\\Users\\Müller\\AppData\\Local\\Kiri\\wsl\\kiri\\ext4.vhdx\"\r\ndetach vdisk\r\n"
        );
        for bad in ["", r#"C:\bad"quote\ext4.vhdx"#, "C:\\bad\r\nline\\ext4.vhdx"] {
            assert_eq!(diskpart_compact_script(Path::new(bad)).unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert_eq!(diskpart_detach_script(Path::new(bad)).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }

        let admin_ps1 = include_str!("../../../contrib/windows/kiri-admin.ps1");
        assert!(admin_ps1.contains("[switch]$CompactVhdx"));
        let opt_pos = admin_ps1.find("Optimize-VHD").expect("Optimize-VHD in kiri-admin.ps1");
        let dp_pos = admin_ps1.find(r#"System32\diskpart.exe"#).expect("diskpart.exe in kiri-admin.ps1");
        assert!(opt_pos < dp_pos, "Optimize-VHD must be attempted before diskpart.exe fallback");
        assert!(admin_ps1.contains("ReparsePoint"), "kiri-admin.ps1 must guard against reparse points");
        assert!(admin_ps1.contains("UTF8Encoding $false"), "kiri-admin.ps1 must write UTF-8 without BOM to -ErrorFile");
    }

    #[test]
    fn compact_uac_cancel_and_utf8_diskpart_errors_classify_cleanly() {
        assert!(classify_compact_result(Ok(0), "").is_ok());

        for cancelled in [
            classify_compact_result(Err(io::Error::from_raw_os_error(1223)), ""),
            classify_compact_result(Ok(1223), ""),
            classify_compact_result(Err(io::Error::from_raw_os_error(740)), ""),
        ] {
            let err = cancelled.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(err.to_string(), UAC_COMPACT_REQUIRED);
        }
        assert!(is_uac_cancelled_os_error(Some(1223)));
        assert!(!is_uac_cancelled_os_error(Some(5)));
        assert!(!is_uac_cancelled_os_error(None));

        let en_locked = "\u{feff}\r\nMicrosoft DiskPart version 10.0.26100.1150\r\n\r\nCopyright (C) Microsoft Corporation.\r\nOn computer: PC100\r\n\r\nDiskPart has encountered an error: The process cannot access the file because it is being used by another process.\r\nSee the System Event Log for more information.\r\n\r\nThere is no virtual disk selected.\r\n";
        assert_eq!(
            classify_compact_result(Ok(1), en_locked).unwrap_err().to_string(),
            "DiskPart has encountered an error: The process cannot access the file because it is being used by another process."
        );

        let de_mid_script = "Microsoft DiskPart-Version 10.0.26100.1150\r\n\r\nCopyright (C) Microsoft Corporation.\r\nAuf Computer: DESKTOP-DE\r\n\r\nDie Datei für den virtuellen Datenträger wurde von DiskPart erfolgreich ausgewählt.\r\n  100 Prozent abgeschlossen\r\nFehler beim Dienst für virtuelle Datenträger:\r\nDer Prozess kann nicht auf die Datei zugreifen, da sie von einem anderen Prozess verwendet wird.\r\n";
        assert_eq!(
            classify_compact_result(Ok(1), de_mid_script).unwrap_err().to_string(),
            "Fehler beim Dienst für virtuelle Datenträger: Der Prozess kann nicht auf die Datei zugreifen, da sie von einem anderen Prozess verwendet wird."
        );

        assert_eq!(
            classify_compact_result(Ok(1), "Failed to compact the virtual disk.\n").unwrap_err().to_string(),
            "Failed to compact the virtual disk."
        );
        assert_eq!(
            classify_compact_result(Ok(5), "   \r\n  ").unwrap_err().to_string(),
            "diskpart compact failed (exit code 5)"
        );
    }

    #[test]
    fn vhdx_unlock_wait_retries_before_escalating_to_wsl_shutdown() {
        // 1. Immediately unlocked: zero sleeps and no wsl --shutdown.
        let mut sleeps = Vec::new();
        let mut shutdowns = 0usize;
        assert!(wait_for_vhdx_unlock(
            || true,
            |d| sleeps.push(d),
            || shutdowns += 1,
        ));
        assert!(sleeps.is_empty());
        assert_eq!(shutdowns, 0);

        // 2. Unlocks on the 4th retry after wsl --terminate: no wsl --shutdown.
        let mut probes = 0usize;
        let mut sleeps = 0usize;
        let mut shutdowns = 0usize;
        assert!(wait_for_vhdx_unlock(
            || {
                probes += 1;
                probes > 4
            },
            |d| {
                assert_eq!(d, VHDX_LOCK_POLL_INTERVAL);
                sleeps += 1;
            },
            || shutdowns += 1,
        ));
        assert_eq!(sleeps, 4);
        assert_eq!(shutdowns, 0);

        // 3. Another WSL distro keeps vmwp.exe holding ext4.vhdx across the terminate window;
        //    escalates to wsl --shutdown once and unlocks 2 polls later.
        let after_shutdown = std::cell::Cell::new(false);
        let mut post_polls = 0usize;
        let mut sleeps = 0usize;
        let mut shutdowns = 0usize;
        assert!(wait_for_vhdx_unlock(
            || {
                if !after_shutdown.get() {
                    false
                } else {
                    post_polls += 1;
                    post_polls > 2
                }
            },
            |_| sleeps += 1,
            || {
                shutdowns += 1;
                after_shutdown.set(true);
            },
        ));
        assert_eq!(shutdowns, 1);
        assert_eq!(sleeps, VHDX_TERMINATE_WAIT_POLLS + 2);

        // 4. Remains locked across both windows: returns false after bounded waits.
        let mut sleeps = 0usize;
        let mut shutdowns = 0usize;
        assert!(!wait_for_vhdx_unlock(
            || false,
            |_| sleeps += 1,
            || shutdowns += 1,
        ));
        assert_eq!(shutdowns, 1);
        assert_eq!(sleeps, VHDX_TERMINATE_WAIT_POLLS + VHDX_SHUTDOWN_WAIT_POLLS);

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let d = scratch("vhdx-lock");
            let f = d.join("ext4.vhdx");
            fs::write(&f, b"vhdxfile").unwrap();
            assert!(imp::vhdx_exclusively_unlocked(&f));
            let held = fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&f).unwrap();
            assert!(!imp::vhdx_exclusively_unlocked(&f));
            drop(held);
            assert!(imp::vhdx_exclusively_unlocked(&f));
            let _ = fs::remove_dir_all(&d);
        }
    }
}
