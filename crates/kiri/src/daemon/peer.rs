//! Who is calling the containerd socket, and whose filesystem their paths
//! name (DESIGN.md section 6).
//!
//! Every connection is tagged when it is accepted: its credentials from the
//! kernel (`getpeereid` on macOS, `SO_PEERCRED` on Linux) and where the
//! client lives. Handlers that read a path from a request (FIFOs, log URIs,
//! bind sources; later phases) resolve it in that peer's filesystem, never
//! in a fixed one. Phase 1 serves no path-bearing RPC; the tag is carried
//! on every request already, so those handlers find it in place.
//!
//! The access rule is checked on accept, before a byte of HTTP/2 is read,
//! as defence in depth behind the socket's own permissions:
//!
//! - macOS: the peer's uid must be the daemon's (the socket is 0600 in a
//!   0700 directory already);
//! - Linux: root, the daemon's own uid, or a member of the socket's group
//!   (`KIRI_SOCKET_GROUP`, `kiri` as packaged), the docker.sock rule. That
//!   access is root-equivalent on a Linux host, as docker's is, so the same
//!   `Gate` decides (access.rs): it asks for the membership as it is now, and
//!   closes the open connections of anyone removed from the group. A
//!   Kubernetes node has no group: root only.

use std::io;
use std::os::unix::net::UnixStream;
#[cfg(target_os = "linux")]
use std::sync::Arc;

#[cfg(target_os = "linux")]
use super::access::{Gate, PinnedPeer, Seat};

/// Where a client lives, which decides how its paths are read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A host whose kernel is not the engine's: macOS, or Windows through
    /// kiri-win's pipe relay. Paths go through the Docker API's rules for
    /// that host (`binds.rs`, `guest_bind_source`).
    HostOtherKernel,
    /// A Linux host that runs containers on its own kernel: plain host
    /// paths, opened with the peer's credentials.
    HostSameKernel,
    /// A container that reached the socket from inside the engine (the
    /// VM's relay, or on a Linux host the socket itself): paths resolve
    /// inside that container's root, by the guest agent.
    Engine { container: String, pid: u32 },
}

/// A connected client, as the kernel describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    /// Its process, where the kernel says (macOS, Linux).
    pub pid: Option<i32>,
    pub kind: Kind,
}

/// The kind of peer a client on this host's socket is.
pub fn host_kind() -> Kind {
    if cfg!(target_os = "macos") {
        return Kind::HostOtherKernel;
    }
    // In WSL the clients that matter are Windows programs relayed by
    // kiri-win; one that dials the socket from inside the distro is
    // treated the same until the relay tags its connections (DESIGN.md 6).
    #[cfg(target_os = "linux")]
    if super::binds::wsl().is_some() {
        return Kind::HostOtherKernel;
    }
    Kind::HostSameKernel
}

/// The peer at the other end of a connected unix socket.
pub fn of(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<Peer> {
    let (uid, gid, pid) = creds(fd)?;
    Ok(Peer { uid, gid, pid, kind: host_kind() })
}

#[cfg(target_os = "linux")]
fn creds(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<(u32, u32, Option<i32>)> {
    use std::os::fd::AsRawFd;
    let mut c = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `len` bytes into `c`, a ucred.
    let r = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut c as *mut libc::ucred).cast(), &mut len) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((c.uid, c.gid, (c.pid > 0).then_some(c.pid)))
}

#[cfg(target_os = "macos")]
fn creds(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<(u32, u32, Option<i32>)> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: getpeereid writes the two ids.
    if unsafe { libc::getpeereid(fd.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: LOCAL_PEERPID writes a pid_t into `pid`.
    let r = unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&mut pid as *mut libc::pid_t).cast(), &mut len) };
    Ok((uid, gid, (r == 0 && pid > 0).then_some(pid)))
}

/// Who may use the socket: the daemon's own uid, on Linux root too, and the
/// socket group's members, as docker.sock's gate knows them.
#[derive(Clone)]
pub struct Rule {
    me: u32,
    /// Linux: docker.sock's gate, when the socket is a group's.
    #[cfg(target_os = "linux")]
    gate: Option<Arc<Gate>>,
}

/// A client let in. While a group's member is connected this is their place
/// at the gate, which closes the connection when they leave the group;
/// dropping it stops the watch.
#[derive(Debug, Default)]
pub struct Admitted {
    #[cfg(target_os = "linux")]
    _seat: Option<Seat>,
}

impl Rule {
    /// The rule for this daemon: its effective uid and, on Linux, the gate of
    /// the group `KIRI_SOCKET_GROUP` names. A Kubernetes node's socket is
    /// root's alone, so the gate is left out there.
    pub fn for_daemon(#[cfg(target_os = "linux")] gate: Option<Arc<Gate>>) -> Rule {
        Rule {
            // SAFETY: geteuid has no preconditions.
            me: unsafe { libc::geteuid() },
            #[cfg(target_os = "linux")]
            gate: gate.filter(|_| !crate::node::node_mode()),
        }
    }

    /// Whether `peer` gets in whatever the group says, so no lookup is needed:
    /// the daemon's own account and, on Linux, root.
    pub fn is_owner(&self, peer: &Peer) -> bool {
        peer.uid == self.me || (cfg!(target_os = "linux") && peer.uid == 0)
    }

    /// Lets `peer`, at the other end of `conn`, in or not (the reason is
    /// logged). It may ask the system's user database, which can take
    /// seconds: not for an async thread, unless `is_owner`.
    ///
    /// A container's client is judged as on the containers' docker.sock
    /// (`Gate::admit_container`): `pinned` is what it was when it connected,
    /// and `in_container` says whether a cgroup is that container's.
    pub fn admit(
        &self,
        conn: &UnixStream,
        peer: &Peer,
        #[cfg(target_os = "linux")] pinned: Option<PinnedPeer>,
        in_container: impl FnOnce(&str) -> bool,
    ) -> Option<Admitted> {
        if self.is_owner(peer) {
            return Some(Admitted::default());
        }
        #[cfg(target_os = "linux")]
        if let Some(gate) = &self.gate {
            let seat = match peer.kind {
                Kind::Engine { .. } => gate.admit_container(conn, pinned, in_container),
                Kind::HostOtherKernel | Kind::HostSameKernel => gate.admit(conn),
            };
            return seat.map(|s| Admitted { _seat: Some(s) });
        }
        let _ = (conn, in_container);
        crate::diag::warn!("containerd socket: client refused", why = "only the engine's own account may use this socket", uid = peer.uid, pid = peer.pid.unwrap_or(0));
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(uid: u32, gid: u32) -> Peer {
        Peer { uid, gid, pid: Some(1), kind: host_kind() }
    }

    /// The rule of a daemon that runs as `me`, with no group.
    fn alone(me: u32) -> Rule {
        Rule {
            me,
            #[cfg(target_os = "linux")]
            gate: None,
        }
    }

    fn gets_in(rule: &Rule, peer: &Peer) -> bool {
        let (a, _b) = UnixStream::pair().unwrap();
        rule.admit(
            &a,
            peer,
            #[cfg(target_os = "linux")]
            None,
            |_| false,
        )
        .is_some()
    }

    #[test]
    fn the_daemons_own_user_gets_in_and_root_only_on_linux() {
        let r = alone(501);
        assert!(gets_in(&r, &peer(501, 20)));
        assert!(!gets_in(&r, &peer(502, 20)));
        // A primary group of the same number says nothing by itself.
        assert!(!gets_in(&r, &peer(502, 501)));
        // macOS: root is not the user who runs Kiri.
        assert_eq!(gets_in(&r, &peer(0, 0)), cfg!(target_os = "linux"));
    }

    /// A connected pair whose client is not root, whoever runs the test, and
    /// the uid the kernel gives for it.
    #[cfg(target_os = "linux")]
    pub(in crate::daemon) fn pair_of_a_user() -> (UnixStream, UnixStream, u32) {
        std::thread::spawn(|| {
            // SAFETY: the raw call changes this thread's ids only (libc's own
            // would change every thread's), and the thread ends here. It fails
            // for a test that is not root, which needs no other id.
            unsafe { libc::syscall(libc::SYS_setresuid, -1i64, 54_321i64, -1i64) };
            let (a, b) = UnixStream::pair().unwrap();
            let uid = of(std::os::fd::AsFd::as_fd(&a)).unwrap().uid;
            assert_ne!(uid, 0);
            (a, b, uid)
        })
        .join()
        .unwrap()
    }

    /// Someone in the group when the daemon started and taken out of it since
    /// kept cri.sock, which is root on the host, until the daemon restarted:
    /// the members were read once, and nothing watched open connections.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_member_removed_after_start_is_refused_and_let_go() {
        use std::io::Read;
        let gate = Gate::for_test("kiri");
        // Not the daemon's own account, so the group decides.
        let rule = Rule { me: u32::MAX, gate: Some(gate.clone()) };
        let (conn, mut client, uid) = pair_of_a_user();
        let who = of(std::os::fd::AsFd::as_fd(&conn)).unwrap();

        gate.recheck_for_test(uid, true);
        let admitted = rule.admit(&conn, &who, None, |_| false).expect("a member gets in");
        assert_eq!(gate.seats_for_test(), 1, "their connection is watched");
        gate.recheck_for_test(uid, true);
        client.set_nonblocking(true).unwrap();
        assert_eq!(client.read(&mut [0; 1]).unwrap_err().kind(), io::ErrorKind::WouldBlock, "still a member: still open");

        gate.recheck_for_test(uid, false);
        client.set_nonblocking(false).unwrap();
        assert_eq!(client.read(&mut [0; 1]).unwrap(), 0, "removed: the open connection ends");
        assert_eq!(gate.seats_for_test(), 0);
        drop(admitted);

        // And no new one, though the client's own ids still say the group.
        let (again, _client, _) = pair_of_a_user();
        let in_group = Peer { gid: super::super::access::group_gid("root".as_ref()).unwrap(), ..who };
        assert!(rule.admit(&again, &in_group, None, |_| false).is_none());
    }

    /// A container's client with no account on this host gets in by the
    /// group's id only from a live container, never as a host peer.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_containers_client_goes_through_the_container_check() {
        let gate = Gate::for_test("kiri");
        let rule = Rule { me: u32::MAX, gate: Some(gate.clone()) };
        let (conn, _client, uid) = pair_of_a_user();
        gate.recheck_for_test(uid, false);
        let who = Peer { kind: Kind::Engine { container: "c".repeat(64), pid: 1 }, ..of(std::os::fd::AsFd::as_fd(&conn)).unwrap() };
        assert!(rule.admit(&conn, &who, None, |_| true).is_none(), "nothing pinned: nothing to go by");
        assert_eq!(gate.seats_for_test(), 0);
    }

    #[test]
    fn credentials_of_a_socket_pair_are_ours() {
        use std::os::fd::AsFd;
        let (a, _b) = UnixStream::pair().unwrap();
        let p = of(a.as_fd()).unwrap();
        // SAFETY: plain id getters.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!((p.uid, p.gid), (uid, gid));
        assert_eq!(p.pid, Some(std::process::id() as i32));
        let rule = Rule::for_daemon(
            #[cfg(target_os = "linux")]
            None,
        );
        assert!(gets_in(&rule, &p));
    }
}
