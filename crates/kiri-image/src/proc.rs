//! The two process questions the store asks the system.

/// Whether process `pid` exists. `kill(pid, 0)` sends nothing: it fails with
/// ESRCH when there is no such process and EPERM when there is one this
/// process may not signal (alive, of another user). Works on every Unix,
/// with or without /proc.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill with signal 0 only checks that the target exists.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// Whether process `pid` exists on Windows. `OpenProcess` fails with
/// `ERROR_ACCESS_DENIED` when the process exists under another account or
/// higher privilege, and `GetExitCodeProcess` reports `STILL_ACTIVE` while it runs.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn alive(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: i32 = 5;
    if pid == 0 {
        return false;
    }
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handles: i32, process_id: u32) -> isize;
        fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
        fn CloseHandle(object: isize) -> i32;
    }
    // SAFETY: `OpenProcess` takes plain integer arguments; when non-zero, `handle`
    // is a valid process handle closed before returning.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            return std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED);
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn alive(_pid: u32) -> bool {
    true
}

/// Effective Unix user ID of this process.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn euid() -> u32 {
    // SAFETY: geteuid takes nothing and cannot fail.
    unsafe { libc::geteuid() }
}

/// Whether this process runs as root, whom file modes do not stop.
#[cfg(all(test, unix))]
pub(crate) fn is_root() -> bool {
    euid() == 0
}

/// Immediately terminates the current test child process with `SIGKILL`,
/// without relying on an external `kill` binary in minimal containers.
#[cfg(all(test, unix))]
#[allow(unsafe_code)]
pub(crate) fn kill_self() -> ! {
    // SAFETY: `raise(SIGKILL)` terminates the calling process unconditionally.
    unsafe {
        libc::raise(libc::SIGKILL);
    }
    std::process::abort()
}
