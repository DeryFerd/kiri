//! One-shot LaunchDaemon helper for `/var/run/docker.sock` on macOS (#1168).
//!
//! Installed as `root:wheel` (`0755`) at
//! `/Library/PrivilegedHelperTools/dev.kiri.docker-socket` from a standalone
//! Developer ID-signed binary in `Kiri.app/Contents/Resources/bin`, so
//! `backgroundtaskmanagementd` attributes `/Library/LaunchDaemons/dev.kiri.docker-socket.plist`
//! (`AssociatedBundleIdentifiers` = `["dev.kiri.app"]`) to Kiri instead of
//! `/bin/sh` ("Unknown Developer"), while never executing user-writable code
//! as `root`.
//!
//! At boot macOS empties `/var/run`; this helper creates the `/var/run/docker.sock`
//! symlink to Kiri's user socket only if nothing (neither a live socket/file nor
//! another engine's symlink, dangling or not) occupies `/var/run/docker.sock`,
//! then exits immediately.

#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::path::Path;
use std::process::ExitCode;

#[cfg(unix)]
const DOCKER_SOCK: &str = "/var/run/docker.sock";

#[cfg(unix)]
fn validate_target(target: &Path) -> io::Result<()> {
    let Some(s) = target.to_str() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket target path is not valid UTF-8"));
    };
    if s.is_empty() || s.contains(['\0', '\n', '\r']) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket target path contains invalid characters"));
    }
    if !target.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket target path must be absolute"));
    }
    Ok(())
}

/// Atomically creates `sock_path -> target` if and only if `sock_path` does
/// not exist yet (not even as a dangling symlink). Returns `Ok(true)` when the
/// symlink was created and `Ok(false)` when `sock_path` was already occupied.
#[cfg(unix)]
fn ensure_docker_sock_at(sock_path: &Path, target: &Path) -> io::Result<bool> {
    validate_target(target)?;
    match std::os::unix::fs::symlink(target, sock_path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(raw_target), None) = (args.next(), args.next()) else {
        eprintln!("usage: kiri-docker-socket <kiri-socket-path>");
        return ExitCode::from(2);
    };
    match ensure_docker_sock_at(Path::new(DOCKER_SOCK), Path::new(&raw_target)) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kiri-docker-socket: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    ExitCode::SUCCESS
}

#[cfg(all(test, unix))]
mod tests {
    use super::ensure_docker_sock_at;
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kiri-docker-socket-bin-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn creates_symlink_only_when_path_is_absent_and_preserves_other_engines() {
        let d = scratch("link");
        let sock = d.join("docker.sock");
        let ours = d.join("Users/ada/.kiri/run/docker.sock");

        // Absent path: creates symlink pointing to Kiri's socket.
        assert!(ensure_docker_sock_at(&sock, &ours).unwrap());
        assert_eq!(std::fs::read_link(&sock).unwrap(), ours);

        // Calling again when Kiri's (dangling) symlink is already present is a clean no-op.
        assert!(!ensure_docker_sock_at(&sock, &ours).unwrap());
        assert_eq!(std::fs::read_link(&sock).unwrap(), ours);

        // Another engine's dangling symlink (e.g. OrbStack before launch) is never replaced.
        std::fs::remove_file(&sock).unwrap();
        let orb = d.join("Users/ada/.orbstack/run/docker.sock");
        std::os::unix::fs::symlink(&orb, &sock).unwrap();
        assert!(!ensure_docker_sock_at(&sock, &ours).unwrap());
        assert_eq!(std::fs::read_link(&sock).unwrap(), orb);

        // Another engine's live Unix socket is never replaced.
        std::fs::remove_file(&sock).unwrap();
        let listener = UnixListener::bind(&sock).unwrap();
        assert!(!ensure_docker_sock_at(&sock, &ours).unwrap());
        {
            use std::os::unix::fs::FileTypeExt as _;
            let ft = std::fs::symlink_metadata(&sock).unwrap().file_type();
            assert!(ft.is_socket() && !ft.is_symlink());
        }
        drop(listener);

        // A plain file is never replaced.
        let _ = std::fs::remove_file(&sock);
        std::fs::write(&sock, "foreign").unwrap();
        assert!(!ensure_docker_sock_at(&sock, &ours).unwrap());
        assert_eq!(std::fs::read_to_string(&sock).unwrap(), "foreign");

        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rejects_empty_relative_or_control_char_targets() {
        let d = scratch("invalid");
        let sock = d.join("docker.sock");
        for bad in ["", "relative/docker.sock", "/Users/ada/bad\nsock", "/Users/ada/bad\rsock", "/Users/ada/bad\0sock"] {
            assert!(ensure_docker_sock_at(&sock, Path::new(bad)).is_err(), "expected error for {bad:?}");
            assert!(std::fs::symlink_metadata(&sock).is_err(), "{bad:?} must not create {sock:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
