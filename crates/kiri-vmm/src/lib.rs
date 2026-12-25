//! Runs Kiri's Linux guest: in a VM with Apple's Virtualization.framework on
//! macOS, and as a plain root process beside the daemon on Linux, where the
//! host's own kernel runs the containers. Both give the daemon the same
//! types: a guest that dials in, and ports to connect to or listen on.

mod stop;

use std::path::PathBuf;

/// One host directory the guest sees over virtiofs, under `name`:
/// `/mnt/<tag>/<name>` in the guest.
#[derive(Debug, Clone)]
pub struct ShareDir {
    pub name: String,
    pub dir: PathBuf,
}

/// The host directories shared with the guest, under one virtiofs tag.
///
/// Named directories rather than their parent: the guest is given the folders
/// a bind mount may name, not the disk they sit on, so a container that
/// reaches the share (a bind of its root, or `--cap-add SYS_ADMIN` and a
/// `mount -t virtiofs <tag>`) gets no more than those folders.
#[derive(Debug, Clone)]
pub struct Share {
    pub tag: String,
    pub dirs: Vec<ShareDir>,
}

/// DNS resolver callback signature: `(wire_query, allow_host_loopback, skip_loopback_53)`.
pub type DnsResolverFn = dyn Fn(&[u8], bool, bool) -> Option<Vec<u8>> + Send + Sync;

/// Host DNS resolver callback used by userspace NAT for gateway port 53
/// queries (UDP and TCP) so split-horizon VPNs, `/etc/resolver`, and DoH/DoT
/// work identically to the daemon's DNS relay.
#[derive(Clone)]
pub struct DnsResolver(pub std::sync::Arc<DnsResolverFn>);

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnsResolver(..)")
    }
}

/// Resolves the macOS VMM backend (`"hvf"` or `"vz"`) from an effective
/// preference (`"auto"`, `"hvf"`, `"vz"`, or unset), host HVF capability, and
/// whether nested virtualization (`/dev/kvm`) is enabled.
///
/// Under `"auto"` (or unset), Kiri selects native Hypervisor.framework on
/// supported Macs unless nested virtualization is enabled, in which case it
/// automatically selects Virtualization.framework so `/dev/kvm` stays available.
pub fn resolve_vmm_backend(vmm: Option<&str>, hvf_supported: bool, nested_enabled: bool) -> &'static str {
    match vmm.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("vz") => "vz",
        Some("hvf") => if hvf_supported { "hvf" } else { "vz" },
        _ => if hvf_supported && !nested_enabled { "hvf" } else { "vz" },
    }
}

#[cfg(target_os = "macos")]
mod apple;
#[cfg(target_os = "macos")]
pub use apple::*;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub mod hvf;

#[cfg(target_os = "macos")]
mod qos;
#[cfg(target_os = "macos")]
pub mod usernet;

#[cfg(any(target_os = "linux", all(test, unix)))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod process;
#[cfg(target_os = "linux")]
pub use process::*;
