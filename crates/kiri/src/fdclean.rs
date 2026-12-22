//! Descriptor hygiene for long-lived and helper child processes spawned by the
//! daemon (#1089, #1537).
//!
//! On macOS, calling `CommandExt::pre_exec` disables Rust std's `posix_spawnp`
//! fast path and forces a raw `fork()` inside a multithreaded process linked
//! against `Network.framework`, which can crash in `nw_settings_child_has_forked`
//! (#1537). To avoid both `fork()` and mutating parent descriptor flags (which
//! breaks inherited FDs and leaves a concurrent-open race), macOS spawns helper
//! processes directly via `posix_spawnp` with `POSIX_SPAWN_CLOEXEC_DEFAULT`,
//! closing every descriptor not explicitly placed in the spawn file actions
//! atomically in the kernel.
//!
//! On other Unix targets, `std::process::Command` runs `SYS_close_range`
//! (`CLOSE_RANGE_CLOEXEC`) or `fcntl(F_SETFD, FD_CLOEXEC)` in `pre_exec`.

use std::ffi::OsStr;
use std::io;
use std::process::{ExitStatus, Output};

/// A spawned helper child whose extra descriptors (`>= 3`) were closed at exec.
pub struct CleanChild {
    #[cfg(target_os = "macos")]
    pid: libc::pid_t,
    #[cfg(target_os = "macos")]
    exited: Option<ExitStatus>,
    #[cfg(not(target_os = "macos"))]
    inner: std::process::Child,
}

impl CleanChild {
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        #[cfg(target_os = "macos")]
        {
            if let Some(status) = self.exited {
                return Ok(Some(status));
            }
            use std::os::unix::process::ExitStatusExt as _;
            let mut raw: libc::c_int = 0;
            loop {
                // SAFETY: `self.pid` is a live child PID owned by this `CleanChild`.
                let rc = unsafe { libc::waitpid(self.pid, &mut raw, libc::WNOHANG) };
                if rc == 0 {
                    return Ok(None);
                }
                if rc == self.pid {
                    let st = ExitStatus::from_raw(raw);
                    self.exited = Some(st);
                    return Ok(Some(st));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.inner.try_wait()
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        #[cfg(target_os = "macos")]
        {
            if let Some(status) = self.exited {
                return Ok(status);
            }
            use std::os::unix::process::ExitStatusExt as _;
            let mut raw: libc::c_int = 0;
            loop {
                // SAFETY: `self.pid` is a live child PID owned by this `CleanChild`.
                let rc = unsafe { libc::waitpid(self.pid, &mut raw, 0) };
                if rc == self.pid {
                    let st = ExitStatus::from_raw(raw);
                    self.exited = Some(st);
                    return Ok(st);
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.inner.wait()
        }
    }

    pub fn kill(&mut self) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            if self.exited.is_some() {
                return Ok(());
            }
            // SAFETY: `self.pid` has not yet been reaped by `waitpid`.
            if unsafe { libc::kill(self.pid, libc::SIGKILL) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(());
                }
                return Err(err);
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.inner.kill()
        }
    }
}

/// Spawns `program` with `args`, redirecting stdin/stdout/stderr to `/dev/null`
/// and closing every descriptor `>= 3` atomically at exec.
pub fn spawn_detached(program: &OsStr, args: &[&OsStr]) -> io::Result<CleanChild> {
    #[cfg(target_os = "macos")]
    {
        macos::spawn(program, args, None)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        close_extra_fds(&mut cmd);
        Ok(CleanChild { inner: cmd.spawn()? })
    }
}

/// Runs `program` with `args`, capturing stdout (stdin and stderr redirected
/// to `/dev/null`) while closing every descriptor `>= 3` atomically at exec.
pub fn output_stdout(program: &OsStr, args: &[&OsStr]) -> io::Result<Output> {
    #[cfg(target_os = "macos")]
    {
        macos::output_stdout(program, args)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        close_extra_fds(&mut cmd);
        cmd.output()
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::CleanChild;
    use std::ffi::{CString, OsStr};
    use std::io::{self, Read as _};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::process::Output;
    use std::ptr;

    // Defined in macOS <spawn.h> as 0x4000: closes every descriptor in the child
    // except those explicitly referenced by posix_spawn_file_actions_t.
    const POSIX_SPAWN_CLOEXEC_DEFAULT: libc::c_short = 0x4000;

    fn snapshot_env() -> Vec<CString> {
        let mut out = Vec::new();
        for (k, v) in std::env::vars_os() {
            let mut buf = Vec::with_capacity(k.len() + 1 + v.len());
            buf.extend_from_slice(k.as_bytes());
            buf.push(b'=');
            buf.extend_from_slice(v.as_bytes());
            if let Ok(cs) = CString::new(buf) {
                out.push(cs);
            }
        }
        out
    }

    struct SpawnAttr(libc::posix_spawnattr_t);
    impl SpawnAttr {
        fn new() -> io::Result<Self> {
            let mut attr: libc::posix_spawnattr_t = ptr::null_mut();
            // SAFETY: initializes `attr` before any use.
            let rc = unsafe { libc::posix_spawnattr_init(&mut attr) };
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            Ok(Self(attr))
        }
    }
    impl Drop for SpawnAttr {
        fn drop(&mut self) {
            // SAFETY: `self.0` was initialized by `posix_spawnattr_init`.
            unsafe {
                let _ = libc::posix_spawnattr_destroy(&mut self.0);
            }
        }
    }

    struct FileActions(libc::posix_spawn_file_actions_t);
    impl FileActions {
        fn new() -> io::Result<Self> {
            let mut actions: libc::posix_spawn_file_actions_t = ptr::null_mut();
            // SAFETY: initializes `actions` before any use.
            let rc = unsafe { libc::posix_spawn_file_actions_init(&mut actions) };
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc));
            }
            Ok(Self(actions))
        }
    }
    impl Drop for FileActions {
        fn drop(&mut self) {
            // SAFETY: `self.0` was initialized by `posix_spawn_file_actions_init`.
            unsafe {
                let _ = libc::posix_spawn_file_actions_destroy(&mut self.0);
            }
        }
    }

    fn to_cstring(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "argument contains interior NUL byte"))
    }

    fn cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [-1 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both ends were just created by `pipe`.
        let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        for fd in [r.as_raw_fd(), w.as_raw_fd()] {
            // SAFETY: setting FD_CLOEXEC on our newly owned pipe ends.
            if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((r, w))
    }

    pub(super) fn spawn(program: &OsStr, args: &[&OsStr], stdout_fd: Option<RawFd>) -> io::Result<CleanChild> {
        let prog_c = to_cstring(program)?;
        let mut argv_c = Vec::with_capacity(args.len() + 1);
        argv_c.push(prog_c.clone());
        for a in args {
            argv_c.push(to_cstring(a)?);
        }
        let mut argv_ptrs: Vec<*mut libc::c_char> = argv_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        argv_ptrs.push(ptr::null_mut());

        let mut attr = SpawnAttr::new()?;
        // SAFETY: `attr.0` is initialized; `POSIX_SPAWN_CLOEXEC_DEFAULT` is a valid macOS flag.
        let rc = unsafe { libc::posix_spawnattr_setflags(&mut attr.0, POSIX_SPAWN_CLOEXEC_DEFAULT) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }

        let mut actions = FileActions::new()?;
        let dev_null = c"/dev/null";
        // SAFETY: `actions.0` is initialized and `dev_null` is NUL-terminated.
        let rc = unsafe { libc::posix_spawn_file_actions_addopen(&mut actions.0, 0, dev_null.as_ptr(), libc::O_RDONLY, 0) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        let rc = match stdout_fd {
            Some(wfd) => {
                // `adddup2` onto fd 1 clears FD_CLOEXEC on fd 1 in the child
                // while `POSIX_SPAWN_CLOEXEC_DEFAULT` closes `wfd` itself.
                // SAFETY: `wfd` is an open pipe write end valid for the duration of `posix_spawnp`.
                unsafe { libc::posix_spawn_file_actions_adddup2(&mut actions.0, wfd, 1) }
            }
            None => {
                // SAFETY: `actions.0` is initialized and `dev_null` is NUL-terminated.
                unsafe { libc::posix_spawn_file_actions_addopen(&mut actions.0, 1, dev_null.as_ptr(), libc::O_WRONLY, 0) }
            }
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        // SAFETY: `actions.0` is initialized and `dev_null` is NUL-terminated.
        let rc = unsafe { libc::posix_spawn_file_actions_addopen(&mut actions.0, 2, dev_null.as_ptr(), libc::O_WRONLY, 0) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }

        let env_c = snapshot_env();
        let mut env_ptrs: Vec<*mut libc::c_char> = env_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        env_ptrs.push(ptr::null_mut());

        let mut pid: libc::pid_t = 0;
        // SAFETY: `prog_c`, `argv_ptrs`, `env_ptrs`, `actions.0`, and `attr.0`
        // all own their backing buffers and remain alive across `posix_spawnp`.
        let rc = unsafe {
            libc::posix_spawnp(
                &mut pid,
                prog_c.as_ptr(),
                &actions.0,
                &attr.0,
                argv_ptrs.as_ptr(),
                env_ptrs.as_ptr(),
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        Ok(CleanChild { pid, exited: None })
    }

    pub(super) fn output_stdout(program: &OsStr, args: &[&OsStr]) -> io::Result<Output> {
        let (read_end, write_end) = cloexec_pipe()?;
        let mut child = spawn(program, args, Some(write_end.as_raw_fd()))?;
        // Close parent's write end immediately so reading EOFs when the child exits.
        drop(write_end);
        let mut reader = std::fs::File::from(read_end);
        let mut stdout = Vec::new();
        let read_res = reader.read_to_end(&mut stdout);
        drop(reader);
        let status = child.wait()?;
        read_res?;
        Ok(Output { status, stdout, stderr: Vec::new() })
    }
}

#[cfg(not(target_os = "macos"))]
fn snapshot_open_fds_above_stderr() -> Vec<std::os::fd::RawFd> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc/self/fd") else {
        return out;
    };
    for entry in entries.flatten() {
        if let Some(s) = entry.file_name().to_str()
            && let Ok(fd) = s.parse::<std::os::fd::RawFd>()
            && fd >= 3
        {
            out.push(fd);
        }
    }
    out
}

/// Ensures the spawned child closes every inherited file descriptor `>= 3` at
/// `exec`, even if a descriptor in the parent was opened without `FD_CLOEXEC`.
#[cfg(not(target_os = "macos"))]
fn close_extra_fds(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    let open_fds = snapshot_open_fds_above_stderr();
    let sweep_to = open_fds
        .iter()
        .copied()
        .max()
        .unwrap_or(256)
        .saturating_add(256)
        .clamp(1024, 16_384);

    // SAFETY: runs between `fork` and `exec` using only async-signal-safe
    // syscalls (`SYS_close_range` with `CLOSE_RANGE_CLOEXEC` on Linux, falling
    // back to `fcntl(F_SETFD, FD_CLOEXEC)`) and reading a pre-allocated slice.
    // Marking `FD_CLOEXEC` rather than calling `close()` keeps Rust std's own
    // `FD_CLOEXEC` failure-reporting pipe alive if `execvp` fails.
    unsafe {
        cmd.pre_exec(move || {
            #[cfg(target_os = "linux")]
            {
                const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
                if libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_uint,
                    libc::c_uint::MAX,
                    CLOSE_RANGE_CLOEXEC,
                ) == 0
                {
                    return Ok(());
                }
            }
            for fd in 3..sweep_to {
                let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            for &fd in &open_fds {
                if fd >= sweep_to {
                    let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    fn raw_uncloexec_listener() -> (OwnedFd, u16) {
        // SAFETY: creating and binding an IPv4 stream socket on 127.0.0.1:0.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            assert!(fd >= 0, "socket failed: {}", std::io::Error::last_os_error());
            let owned = OwnedFd::from_raw_fd(fd);
            let one: libc::c_int = 1;
            libc::setsockopt(
                owned.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let mut sin: libc::sockaddr_in = std::mem::zeroed();
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
            sin.sin_port = 0;
            #[cfg(target_os = "macos")]
            {
                sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            assert_eq!(
                libc::bind(
                    owned.as_raw_fd(),
                    (&sin as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                ),
                0
            );
            assert_eq!(libc::listen(owned.as_raw_fd(), 16), 0);
            // Deliberately strip FD_CLOEXEC so an unguarded child would inherit the listener.
            assert_eq!(libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, 0), 0);
            assert_eq!(libc::fcntl(owned.as_raw_fd(), libc::F_GETFD) & libc::FD_CLOEXEC, 0);

            let mut bound: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            assert_eq!(
                libc::getsockname(owned.as_raw_fd(), (&mut bound as *mut libc::sockaddr_in).cast(), &mut len),
                0
            );
            (owned, u16::from_be(bound.sin_port))
        }
    }

    #[test]
    fn child_does_not_inherit_low_or_high_listening_sockets() {
        // Run in an isolated subprocess so stripping FD_CLOEXEC from test sockets
        // cannot be inherited by unrelated tests forking on parallel cargo test threads.
        const CHILD: &str = "KIRI_TEST_FDCLEAN_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "fdclean::tests::child_does_not_inherit_low_or_high_listening_sockets",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let (low_sock, low_port) = raw_uncloexec_listener();
        let (base_high, high_port) = raw_uncloexec_listener();
        // Move the second listener to a high descriptor number above 1024 when
        // RLIMIT_NOFILE permits, still without FD_CLOEXEC.
        let high_sock = unsafe {
            let duped = libc::fcntl(base_high.as_raw_fd(), libc::F_DUPFD, 2048);
            if duped >= 0 {
                drop(base_high);
                assert_eq!(libc::fcntl(duped, libc::F_SETFD, 0), 0);
                OwnedFd::from_raw_fd(duped)
            } else {
                base_high
            }
        };

        let mut child = spawn_detached(OsStr::new("/bin/sleep"), &[OsStr::new("30")]).expect("spawn sleep");

        // Parent's own descriptors were NOT mutated on any platform (including macOS).
        assert_eq!(unsafe { libc::fcntl(low_sock.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        assert_eq!(unsafe { libc::fcntl(high_sock.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);

        // Close parent copies while the child stays alive: both ports must be free immediately.
        drop(low_sock);
        drop(high_sock);
        assert!(child.try_wait().unwrap().is_none(), "child must still be running");

        let rebound_low = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], low_port)))
            .expect("rebind low port while child is alive");
        let rebound_high = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], high_port)))
            .expect("rebind high port while child is alive");
        drop((rebound_low, rebound_high));

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn preserves_stdio_pipes_and_exec_error_reporting() {
        let err = output_stdout(OsStr::new("/nonexistent/kiri-fdclean-missing-binary"), &[])
            .expect_err("missing binary must report exec failure");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

        let out = output_stdout(OsStr::new("/bin/echo"), &[OsStr::new("hello-stdio")]).expect("spawn echo");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hello-stdio\n");
    }

    #[test]
    fn spawn_clean_preserves_parent_fds_and_closes_extra_fds() {
        // Verifies #1537: `output_stdout` captures stdout cleanly while closing
        // un-cloexec FDs in the child and leaving parent descriptor flags untouched
        // (essential for CLI `--secret src=/dev/fd/N` handoff and avoiding races).
        const CHILD: &str = "KIRI_TEST_FDCLEAN_OUTPUT_PARENT_FDS";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "fdclean::tests::spawn_clean_preserves_parent_fds_and_closes_extra_fds",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }

        let (sock, _port) = raw_uncloexec_listener();
        let fd_num = sock.as_raw_fd();
        // Ask the child shell whether `fd_num` is still open in the child.
        let probe = format!("test ! -e /dev/fd/{fd_num} && echo closed");
        let out = output_stdout(OsStr::new("/bin/sh"), &[OsStr::new("-c"), OsStr::new(&probe)])
            .expect("spawn sh probe");
        assert!(out.status.success(), "child probe failed: {:?}", out.status);
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "closed");

        // Parent's own FD_CLOEXEC flag must still be 0.
        let flags = unsafe { libc::fcntl(fd_num, libc::F_GETFD) };
        assert!(flags >= 0, "fcntl(F_GETFD) failed");
        assert_eq!(flags & libc::FD_CLOEXEC, 0, "parent descriptor flags must not be mutated");
    }
}
