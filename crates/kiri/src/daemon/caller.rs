//! Where an API request comes from: this machine's own programs (the CLI,
//! the window, tools run by the person), or a container that was given the
//! engine's socket (`-v /var/run/docker.sock:/var/run/docker.sock`).
//!
//! What this stops: a container changing Kiri's settings through the
//! engine's API. Docker's API has nothing that changes the engine's own
//! settings, and Kiri's own endpoints that change something (its settings,
//! Stop, Sleep, ports, USB, the builder's limits) refuse a container's
//! connection (api.rs, `CONTAINER_MAY`).
//!
//! What it doesn't, as with Docker:
//! - A container you give writable host folders (`-v $HOME:/m`) can change
//!   your files there, Kiri's settings among them.
//! - A container that may create containers with `--privileged`,
//!   `--pid=host`, `SYS_ADMIN`, `--device` or a mount of the host's root
//!   is as good as root on this machine.
//!
//! Which one a connection is comes from where it arrived, never from
//! anything the other end says or is:
//! - On a Mac, a container reaches the daemon only through the VM's relay
//!   (ports::serve_engine_api).
//! - On Linux and in WSL, a container that mounts the engine's socket is
//!   given a socket of its own beside it ([`container_socket`], binds.rs),
//!   served by the same API. One that mounts the folder the sockets are in
//!   finds the daemon's own there too, so on that one a connection from a
//!   process in a container's cgroup is a container's ([`on_host_socket`]).

use std::path::{Path, PathBuf};

/// Who is at the other end of an API connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    /// This machine's programs, on the daemon's own socket.
    Host,
    /// A container, through the VM's relay or its own socket.
    Container,
    /// Another WSL 2 distro, on `/mnt/wsl/kiri/sockets/<distro>/docker.sock`.
    Wsl(String),
}

impl Caller {
    pub fn wsl_distro(&self) -> Option<&str> {
        match self {
            Caller::Wsl(distro) => Some(distro),
            Caller::Host | Caller::Container => None,
        }
    }
}

/// The socket containers that mount the engine's are given, beside the
/// daemon's own: `docker.sock` → `docker.container.sock`.
pub fn container_socket(own: &Path) -> PathBuf {
    let stem = own.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "docker".into());
    own.with_file_name(format!("{stem}.container.sock"))
}

/// Who made a connection on the daemon's own socket on a Linux host: `pid`
/// from the kernel, `cgroup` its `/proc/<pid>/cgroup` (None: unreadable), and
/// `is_container` whether that is one of Kiri's containers.
///
/// A process that is gone, leaving the connection to a child, could have been
/// in a container, so it counts as one: that only takes away what a container
/// may not do. No pid means a process outside the daemon's own pid namespace,
/// where none of its containers are.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn on_host_socket(pid: Option<i32>, cgroup: Option<&str>, is_container: impl FnOnce(&str) -> bool) -> Caller {
    match (pid, cgroup) {
        (None, _) => Caller::Host,
        (Some(_), None) => Caller::Container,
        (Some(_), Some(cg)) if is_container(cg) => Caller::Container,
        (Some(_), Some(_)) => Caller::Host,
    }
}

/// What a `/proc/<pid>/cgroup` may name a container by: every folder's name,
/// in each hierarchy listed, as `<id>` (the agent's own, or under a
/// `--cgroup-parent`) or `kiri-<id>.scope` (the systemd driver). Which of
/// them are Kiri's containers is for the engine to say, whatever their form.
fn cgroup_ids(cgroup: &str) -> impl Iterator<Item = &str> {
    cgroup
        .lines()
        .filter_map(|l| l.splitn(3, ':').nth(2))
        .flat_map(|path| path.split('/'))
        .map(|dir| dir.strip_prefix("kiri-").and_then(|d| d.strip_suffix(".scope")).unwrap_or(dir))
        .filter(|id| !id.is_empty())
}

/// Whether `id` is a build step's container (buildports.rs). Known by its
/// form: the engine forgets a cancelled step that does not exit, which still
/// runs.
fn is_step(id: &str) -> bool {
    id.strip_prefix(super::engine::STEP_ID_PREFIX)
        .is_some_and(|hex| hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Whether a `/proc/<pid>/cgroup` is of a process in a container: a build
/// step's, or one `known` (the engine) has under one of the names in it.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn in_container(cgroup: &str, known: impl Fn(&str) -> bool) -> bool {
    cgroup_ids(cgroup).any(|id| is_step(id) || known(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A container given the whole run folder (`-v /run/kiri:/run/kiri`)
    /// reached the daemon's own socket and was taken for this machine's
    /// programs: `POST /kiri/build` read host files for it.
    #[test]
    fn a_container_on_the_hosts_own_socket_is_a_container() {
        let (ours, other) = ("a".repeat(64), "b".repeat(64));
        let who = |cg: &str| on_host_socket(Some(7), Some(cg), |cg| in_container(cg, |id| id == ours));
        for inside in [
            format!("0::/kiri/{ours}\n"),
            format!("0::/kiri/{ours}/init.scope\n"),
            format!("0::/system.slice/kiri.service/kiri/{ours}\n"),
            format!("0::/my-parent/{ours}\n"),
            format!("0::/kiri.slice/kiri-{ours}.scope\n"),
            format!("0::/kubepods.slice/kubepods-pod1.slice/kiri-{ours}.scope/app\n"),
            // cgroup v1, and v1 beside v2.
            format!("12:memory:/kiri/{ours}\n11:cpu,cpuacct:/kiri/{ours}\n"),
            format!("12:pids:/kiri/{ours}\n0::/\n"),
            // Named systemd hierarchies have a colon-free path after two.
            format!("1:name=systemd:/kiri/{ours}\n"),
        ] {
            assert_eq!(who(&inside), Caller::Container, "{inside}");
        }
        for outside in [
            "0::/\n".to_owned(),
            "0::/user.slice/user-1000.slice/session-2.scope\n".into(),
            "0::/system.slice/kiri.service\n".into(),
            // Another engine's container, and near misses.
            format!("0::/docker/{other}\n"),
            format!("0::/kiri/{}\n", &ours[..63]),
            format!("0::/kiri/{ours}a\n"),
            format!("0::/kiri/{}\n", ours.to_uppercase()),
            format!("0::/kiri.slice/docker-{ours}.scope\n"),
            String::new(),
        ] {
            assert_eq!(who(&outside), Caller::Host, "{outside}");
        }
    }

    /// Only names of 64 hex digits were looked at, so a `RUN` step, whose
    /// container is `step-<32 hex digits>`, was taken for this machine's.
    #[test]
    fn a_build_step_on_the_hosts_own_socket_is_a_container() {
        let step = format!("{}{}", crate::daemon::engine::STEP_ID_PREFIX, crate::daemon::engine::random_hex(16));
        let who = |cg: &str, known: &str| on_host_socket(Some(7), Some(cg), |cg| in_container(cg, |id| id == known));
        for inside in [
            format!("0::/kiri/{step}\n"),
            format!("0::/kiri/{step}/sub\n"),
            format!("0::/system.slice/kiri.service/kiri/{step}\n"),
            format!("0::/kiri.slice/kiri-{step}.scope\n"),
            format!("12:memory:/kiri/{step}\n0::/\n"),
        ] {
            // The engine has forgotten it.
            assert_eq!(who(&inside, ""), Caller::Container, "{inside}");
        }
        for outside in ["step-".to_owned(), "step-1".into(), "step-batch".into(), step[..36].to_owned(), format!("{step}0"), step.to_uppercase(), step[5..].to_owned()] {
            assert_eq!(who(&format!("0::/kiri/{outside}\n"), ""), Caller::Host, "{outside}");
        }
        // Any other form of id is a container's when the engine has it.
        assert_eq!(who("0::/kiri/some-other-id\n", "some-other-id"), Caller::Container);
        assert_eq!(who("0::/kiri/some-other-id\n", "another"), Caller::Host);
    }

    #[test]
    fn a_client_that_cannot_be_looked_at_is_not_the_hosts() {
        assert_eq!(on_host_socket(Some(7), None, |_| false), Caller::Container);
        // Outside the daemon's pid namespace: not one of its containers.
        assert_eq!(on_host_socket(None, None, |_| true), Caller::Host);
    }

    #[test]
    fn the_container_socket_sits_beside_the_daemons() {
        assert_eq!(container_socket(Path::new("/home/me/.kiri/run/docker.sock")), Path::new("/home/me/.kiri/run/docker.container.sock"));
        assert_eq!(container_socket(Path::new("/run/kiri/engine")), Path::new("/run/kiri/engine.container.sock"));
    }
}
