//! `kiri raw run`: boots the guest, makes sure the image's layers are unpacked
//! there, runs one container and streams its output.

use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use kiri_image::{Client, Image, Platform, Reference, Store};
use kiri_proto::{Stream, run_flags};

use crate::guest::{BootOptions, Guest, NetConfig, RunRequest};

const USAGE: &str = "usage: kiri raw run [--rm] [-e KEY=VALUE]... [-u USER] [-w DIR] [-p [HOST_IP:]HOST_PORT:GUEST_PORT]... [--network bridge|host|none] [--timings] IMAGE [COMMAND [ARG...]]

Containers default to bridged networking with outbound internet and DNS;
pass -p [HOST_IP:]HOST_PORT:GUEST_PORT (defaulting to 127.0.0.1) to forward
host TCP ports into the container, or --network host|none.";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum NetworkMode {
    #[default]
    Bridge,
    Host,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortMapping {
    host_ip: IpAddr,
    host_port: u16,
    guest_port: u16,
}

impl PortMapping {
    fn host_addr(self) -> SocketAddr {
        SocketAddr::new(self.host_ip, self.host_port)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    remove: bool,
    env: Vec<String>,
    user: Option<String>,
    workdir: Option<String>,
    network: NetworkMode,
    publish: Vec<PortMapping>,
    timings: bool,
    image: String,
    command: Vec<String>,
}

fn parse_port_number(raw: &str, label: &str) -> Result<u16, String> {
    let p: u16 = raw.parse().map_err(|_| format!("invalid {label} port {raw:?}"))?;
    if p == 0 {
        return Err(format!("invalid {label} port {raw:?}: port must be 1-65535"));
    }
    Ok(p)
}

fn parse_publish(spec: &str) -> Result<PortMapping, String> {
    let (addr_part, proto) = match spec.rsplit_once('/') {
        Some((head, p)) => (head, p.to_ascii_lowercase()),
        None => (spec, "tcp".to_owned()),
    };
    if proto == "udp" {
        return Err(format!("invalid publish spec {spec:?}: UDP port publishing is not supported in kiri raw run; only TCP"));
    }
    if proto != "tcp" {
        return Err(format!("invalid publish spec {spec:?}: unsupported protocol {proto:?} (expected tcp)"));
    }
    let (host_part, guest_raw) = addr_part
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid publish spec {spec:?}: expected [HOST_IP:]HOST_PORT:GUEST_PORT"))?;
    let guest_port = parse_port_number(guest_raw, "guest")?;

    let (host_ip, host_port) = if let Some(rest) = host_part.strip_prefix('[') {
        let (ip_str, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid publish spec {spec:?}: expected [IPv6]:HOST_PORT:GUEST_PORT"))?;
        let ip: IpAddr = ip_str.parse().map_err(|_| format!("invalid host IP {ip_str:?} in publish spec {spec:?}"))?;
        let hp = parse_port_number(port_part, "host")?;
        (ip, hp)
    } else if let Some((ip_str, port_part)) = host_part.rsplit_once(':') {
        let ip: IpAddr = if ip_str.is_empty() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            ip_str.parse().map_err(|_| format!("invalid host IP {ip_str:?} in publish spec {spec:?}"))?
        };
        let hp = parse_port_number(port_part, "host")?;
        (ip, hp)
    } else {
        let hp = parse_port_number(host_part, "host")?;
        (IpAddr::V4(Ipv4Addr::LOCALHOST), hp)
    };
    Ok(PortMapping { host_ip, host_port, guest_port })
}

fn parse_network(raw: &str) -> Result<NetworkMode, String> {
    match raw {
        "bridge" | "default" => Ok(NetworkMode::Bridge),
        "host" => Ok(NetworkMode::Host),
        "none" => Ok(NetworkMode::None),
        _ => Err(format!("--network {raw} is not supported; expected bridge, host, or none")),
    }
}

fn parse(args: &[String]) -> io::Result<Option<Options>> {
    let bad = |m: String| io::Error::new(io::ErrorKind::InvalidInput, format!("{m}\n\n{USAGE}"));
    let mut o = Options::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |flag: &str| it.next().cloned().ok_or_else(|| bad(format!("{flag} needs a value")));
        match a.as_str() {
            "--rm" => o.remove = true,
            "--timings" => o.timings = true,
            "-e" | "--env" => o.env.push(value(a)?),
            "-u" | "--user" => o.user = Some(value(a)?),
            "-w" | "--workdir" => o.workdir = Some(value(a)?),
            "-p" | "--publish" => {
                let v = value(a)?;
                let mapping = parse_publish(&v).map_err(bad)?;
                if o.publish.iter().any(|m| m.host_addr() == mapping.host_addr()) {
                    return Err(bad(format!("duplicate host port binding {}", mapping.host_addr())));
                }
                o.publish.push(mapping);
            }
            "--network" | "--net" => {
                let v = value(a)?;
                o.network = parse_network(&v).map_err(bad)?;
            }
            "-h" | "--help" => return Ok(None),
            "--" => {
                if let Some(img) = it.next() {
                    o.image = img.clone();
                    o.command = it.cloned().collect();
                }
                break;
            }
            s if s.starts_with("-p=") || s.starts_with("--publish=") => {
                let v = s.split_once('=').map_or("", |(_, v)| v);
                let mapping = parse_publish(v).map_err(bad)?;
                if o.publish.iter().any(|m| m.host_addr() == mapping.host_addr()) {
                    return Err(bad(format!("duplicate host port binding {}", mapping.host_addr())));
                }
                o.publish.push(mapping);
            }
            s if s.starts_with("--network=") || s.starts_with("--net=") => {
                let v = s.split_once('=').map_or("", |(_, v)| v);
                o.network = parse_network(v).map_err(bad)?;
            }
            s if s.starts_with('-') => return Err(bad(format!("unknown option {s}"))),
            _ => {
                o.image = a.clone();
                o.command = it.cloned().collect();
                break;
            }
        }
    }
    if o.image.is_empty() {
        return Err(bad("no image given".into()));
    }
    if o.network == NetworkMode::None && !o.publish.is_empty() {
        return Err(bad("a container with --network none cannot publish ports".into()));
    }
    Ok(Some(o))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawBridge {
    bridge: String,
    ip: [u8; 4],
    prefix: u8,
    gateway: [u8; 4],
}

/// Picks a temporary `kiri`-prefixed bridge interface name (`kirir<4-hex>`,
/// matching the agent's `kiri*` firewall, redirect, and `RemoveBridge` prefix)
/// and allocates a non-overlapping IPv4 subnet via `network::free_subnet`.
fn pick_raw_bridge_with<F, E>(
    id: &str,
    mut alloc_subnet: F,
    mut iface_exists: E,
) -> io::Result<RawBridge>
where
    F: FnMut() -> Option<([u8; 4], u8)>,
    E: FnMut(&str) -> bool,
{
    let (subnet, prefix) = alloc_subnet().ok_or_else(|| io::Error::other("no free IPv4 subnet available for kiri raw run"))?;
    let base: String = id.chars().filter(char::is_ascii_hexdigit).take(4).collect();
    let seed = u16::from_str_radix(&base, 16).unwrap_or(0);
    let mut bridge = None;
    for offset in 0..64u16 {
        let candidate = if offset == 0 && !base.is_empty() {
            format!("kirir{base}")
        } else {
            format!("kirir{:04x}", seed.wrapping_add(offset))
        };
        if !iface_exists(&candidate) {
            bridge = Some(candidate);
            break;
        }
    }
    let bridge = bridge.ok_or_else(|| io::Error::other("could not allocate a free kiri raw bridge interface name"))?;
    let base_u32 = u32::from_be_bytes(subnet);
    let gateway = (base_u32 + 1).to_be_bytes();
    let ip = (base_u32 + 2).to_be_bytes();
    Ok(RawBridge { bridge, ip, prefix, gateway })
}

fn pick_raw_bridge(id: &str) -> io::Result<RawBridge> {
    pick_raw_bridge_with(
        id,
        || crate::daemon::network::free_subnet(&[], false),
        |name| cfg!(target_os = "linux") && std::path::Path::new("/sys/class/net").join(name).exists(),
    )
}

/// Host aliases matching daemon containers (`engine.rs`), using `HOST_ADDR` so
/// `kiri-init` translates them consistently for macOS VM, WSL host relay, and
/// plain Linux (bridge gateway or `127.0.0.1` in `--network host`).
fn raw_extra_hosts(mode: NetworkMode) -> Vec<String> {
    if mode == NetworkMode::None {
        return Vec::new();
    }
    let addr = crate::daemon::ports::HOST_ADDR;
    vec![
        format!("{addr}\thost.docker.internal"),
        format!("{addr}\thost.kiri.internal"),
        format!("{addr}\tgateway.docker.internal"),
    ]
}

/// Wires host-side vsock relays and waits for the VM uplink on macOS so a raw
/// guest has outbound TCP/UDP/ICMP networking and DNS resolution.
fn setup_networking(guest: &mut Guest, store: &Store, mode: NetworkMode) -> io::Result<()> {
    if mode == NetworkMode::None {
        return Ok(());
    }
    guest.listen(crate::daemon::ports::HOST_BOUND_PORT, Box::new(crate::daemon::ports::serve_host_bound))?;
    guest.listen(crate::daemon::ports::HOST_UDP_PORT, Box::new(crate::daemon::ports::serve_host_udp))?;
    guest.listen(kiri_proto::EGRESS_TCP_PORT, Box::new(crate::daemon::ports::serve_egress))?;
    #[cfg(target_os = "macos")]
    {
        guest.listen(kiri_proto::EGRESS_ICMP_PORT, Box::new(crate::daemon::ports::serve_egress_icmp))?;
        guest.listen(kiri_proto::DNS_RELAY_PORT, Box::new(crate::daemon::dns::serve_relay))?;
        let (shared_nat, userspace_nat) = crate::daemon::engine::effective_nat_modes(
            crate::daemon::engine::shared_nat(),
            crate::daemon::engine::userspace_nat(),
            kiri_vmm::hvf_active(),
        );
        crate::daemon::ports::set_shared_nat_active(Some(shared_nat));
        crate::daemon::ports::set_userspace_nat_active(Some(userspace_nat));
        if shared_nat || userspace_nat {
            ensure_raw_uplink(guest, store, shared_nat, userspace_nat)?;
        }
        let routes = crate::daemon::ports::current_egress_routes();
        if !routes.is_empty()
            && let Err(e) = guest.set_egress_routes(&routes)
        {
            eprintln!("kiri: warning: could not configure outbound egress routes: {e}");
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = store;
    Ok(())
}

#[cfg(target_os = "macos")]
fn ensure_raw_uplink(guest: &mut Guest, store: &Store, shared_nat: bool, userspace_nat: bool) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        // Only retry on a complete protocol `Ok(None)` ("no uplink lease");
        // propagate any timeout, framing, or transport error so we never
        // continue using a desynchronized control stream.
        if let Some((_ip, gw)) = guest.uplink_within(Duration::from_secs(2))? {
            if shared_nat {
                crate::daemon::ports::set_vm_subnet(gw, crate::daemon::ports::VM_UPLINK_PREFIX);
            }
            return Ok(());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
    if userspace_nat {
        guest.set_uplink(kiri_vmm::usernet::GUEST_IP, 24, kiri_vmm::usernet::GW_IP, kiri_vmm::usernet::GW_IP)?;
    } else {
        match crate::daemon::vmnet::discover_uplink(store.root()) {
            Ok((b, ip)) => {
                crate::daemon::ports::set_vm_subnet(b.gateway, crate::daemon::ports::VM_UPLINK_PREFIX);
                guest.set_uplink(ip, b.prefix, b.gateway, b.gateway)?;
            }
            Err(e) => eprintln!("kiri: warning: VM uplink DHCP timed out and static fallback failed: {e}"),
        }
    }
    Ok(())
}

/// Active host TCP port forwarders for `kiri raw run -p ...`.
struct PortForwarders {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    relays: Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
    _host_port_53: Option<crate::daemon::ports::HostPort53Guard>,
}

impl PortForwarders {
    fn bind_all(mappings: &[PortMapping]) -> io::Result<Vec<(TcpListener, PortMapping)>> {
        let mut bound = Vec::with_capacity(mappings.len());
        for &m in mappings {
            let listener = TcpListener::bind(m.host_addr())
                .map_err(|e| io::Error::new(e.kind(), format!("bind {}: {e}", m.host_addr())))?;
            listener.set_nonblocking(true)?;
            bound.push((listener, m));
        }
        Ok(bound)
    }

    fn start_with<F>(bound: Vec<(TcpListener, PortMapping)>, relay: Arc<F>) -> io::Result<Self>
    where
        F: Fn(TcpStream, u16) -> io::Result<()> + Send + Sync + 'static,
    {
        let host_port_53 = bound
            .iter()
            .any(|(_, m)| m.host_port == 53)
            .then(crate::daemon::ports::HostPort53Guard::acquire);
        // Construct the guard first so a partial spawn error cleanly stops
        // every thread already started.
        let mut fw = Self {
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::with_capacity(bound.len()),
            relays: Arc::new(std::sync::Mutex::new(Vec::new())),
            _host_port_53: host_port_53,
        };
        for (listener, mapping) in bound {
            let stop_flag = Arc::clone(&fw.stop);
            let relay_fn = Arc::clone(&relay);
            let relays = Arc::clone(&fw.relays);
            let handle = std::thread::Builder::new()
                .name(format!("kiri-raw-port-{}", mapping.host_port))
                .spawn(move || {
                    let fd = listener.as_raw_fd();
                    while !stop_flag.load(Ordering::Acquire) {
                        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                        // SAFETY: polling a valid non-blocking listener owned by this thread.
                        let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                        if rc <= 0 {
                            continue;
                        }
                        while !stop_flag.load(Ordering::Acquire) {
                            match listener.accept() {
                                Ok((stream, peer)) => {
                                    let Some(permit) = crate::daemon::ports::acquire_tcp_permit(peer.ip()) else {
                                        crate::diag::debug!("raw published port refused connection over limit", peer = peer);
                                        drop(stream);
                                        continue;
                                    };
                                    let relay_conn = Arc::clone(&relay_fn);
                                    let guest_port = mapping.guest_port;
                                    match std::thread::Builder::new().name("kiri-raw-conn".into()).spawn(move || {
                                        let _permit = permit;
                                        if let Err(e) = relay_conn(stream, guest_port) {
                                            crate::diag::debug!("raw published port relay ended", port = guest_port, error = e);
                                        }
                                    }) {
                                        Ok(h) => {
                                            if let Ok(mut list) = relays.lock() {
                                                list.retain(|t| !t.is_finished());
                                                list.push(h);
                                            }
                                        }
                                        Err(e) => crate::diag::debug!("could not spawn raw relay thread", error = e),
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) => {
                                    crate::diag::debug!("raw published port accept error", port = mapping.host_port, error = e);
                                    std::thread::sleep(Duration::from_millis(20));
                                    break;
                                }
                            }
                        }
                    }
                })?;
            fw.threads.push(handle);
        }
        Ok(fw)
    }

    fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        // Briefly drain finished/short-lived active relays without hanging indefinitely.
        let deadline = Instant::now() + Duration::from_millis(250);
        let handles: Vec<JoinHandle<()>> = self.relays.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default();
        for h in handles {
            while !h.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if h.is_finished() {
                let _ = h.join();
            }
        }
    }
}

impl Drop for PortForwarders {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Finds the image locally, pulling it first if needed, and holds every blob
/// it references ([`Store::hold_image`]) so a concurrent tag replacement or
/// removal cannot delete them before layers are sent to the guest.
pub fn image(store: &Store, name: &str) -> io::Result<(Image, Vec<kiri_image::store::Pin>)> {
    let reference = Reference::parse(name).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if let Some(found) = store.find_pinned(&reference.short())? {
        return Ok(found);
    }
    eprintln!("Unable to find image '{}' locally; pulling", reference.short());
    let pulled = Client::new().pull(store, &reference, &Platform::host_linux(), &|_| {}).map_err(io::Error::other)?;
    let pins = store.hold_image(&pulled);
    Ok((pulled, pins))
}

trait LayerSync {
    fn has_layer(&mut self, digest: &str, expected_diff_id: &str) -> io::Result<bool>;
    fn send_layer(&mut self, digest: &str, expected_diff_id: &str, blob: &std::path::Path) -> io::Result<u64>;
}

impl LayerSync for Guest {
    fn has_layer(&mut self, digest: &str, expected_diff_id: &str) -> io::Result<bool> {
        Guest::has_layer(self, digest, expected_diff_id)
    }

    fn send_layer(&mut self, digest: &str, expected_diff_id: &str, blob: &std::path::Path) -> io::Result<u64> {
        Guest::send_layer(self, digest, expected_diff_id, blob)
    }
}

/// Makes sure every layer of `image` is durably unpacked in the guest with its
/// verified `diff_id`. Returns how many had to be sent.
pub fn ensure_layers(guest: &mut Guest, store: &Store, image: &Image) -> io::Result<usize> {
    ensure_layers_with(store, image, guest)
}

fn ensure_layers_with(
    store: &Store,
    image: &Image,
    target: &mut impl LayerSync,
) -> io::Result<usize> {
    let held = store.hold_image(image);
    let diff_ids = store.checked_diff_ids(image)?;
    let mut sent = 0;
    let mut unpacked: Vec<(String, String, u64)> = Vec::new();
    for (layer, want) in image.layers.iter().zip(&diff_ids) {
        let verified_done = store
            .verified_layer_entry(&layer.digest)
            .is_some_and(|e| e.diff_id.as_deref() == Some(want.as_str()));
        // Never skip `send_layer` or evict a host blob solely on `has_layer`:
        // `layers::present` also returns true for uncommitted `NO_SYNC` `.staging`
        // markers left by crashed or live builds.
        if !verified_done || !target.has_layer(&layer.digest, want)? {
            let unpacked_bytes = target.send_layer(&layer.digest, want, &store.verified_blob_path(&layer.digest)?)?;
            unpacked.push((layer.digest.clone(), want.clone(), unpacked_bytes));
            sent += 1;
        } else if store.blob_path(&layer.digest).is_ok_and(|p| p.is_file()) {
            let unpacked_bytes = store.known_unpacked_len(&layer.digest).unwrap_or(layer.size);
            unpacked.push((layer.digest.clone(), want.clone(), unpacked_bytes));
        }
    }
    let mut evict = Vec::new();
    if !unpacked.is_empty() {
        let marked = store.mark_layers_unpacked_matching(&unpacked)?;
        for (digest, _, _) in &unpacked {
            if kiri_image::store::digest_hex(digest)
                .ok()
                .is_some_and(|h| marked.contains(&format!("sha256:{}", h.to_ascii_lowercase())))
            {
                evict.push(digest.clone());
            }
        }
    }
    drop(held);
    for digest in &evict {
        store.evict_refetchable_blob(digest);
    }
    Ok(sent)
}

/// Docker's rule: the command replaces the image's Cmd; the entrypoint stays.
pub fn argv(image: &Image, command: &[String]) -> Vec<String> {
    let cmd = if command.is_empty() { &image.config.cmd } else { command };
    image.config.entrypoint.iter().chain(cmd).cloned().collect()
}

/// Top layer first, as overlayfs lists lower directories.
pub fn layers_top_down(image: &Image) -> Vec<String> {
    image.layers.iter().rev().map(|l| l.digest.clone()).collect()
}

/// A fresh 12-hex-digit container id.
pub fn new_id() -> String {
    let mut b = [0u8; 6];
    let filled = std::fs::File::open("/dev/urandom").and_then(|mut f| io::Read::read_exact(&mut f, &mut b));
    if filled.is_err() {
        let t = Instant::now().elapsed().as_nanos() as u64 ^ std::process::id() as u64;
        b.copy_from_slice(&t.to_le_bytes()[..6]);
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn run(args: &[String]) -> io::Result<()> {
    let Some(o) = parse(args)? else {
        println!("{USAGE}");
        return Ok(());
    };
    if o.network == NetworkMode::Host && !o.publish.is_empty() {
        eprintln!("kiri: published ports are discarded when using --network host");
    }
    let t0 = Instant::now();
    let store = Store::open(Store::default_root()?)?;
    let (image, _blob_pins) = image(&store, &o.image)?;
    let argv = argv(&image, &o.command);
    if argv.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} has no default command; give one", image.name)));
    }
    // Bind host ports after resolving the image (so clients do not hang during
    // a pull) and before booting the guest (so port conflicts fail fast), then
    // start accepting only once `Msg::Started` confirms the bridge exists.
    let mut pending_ports = if o.network == NetworkMode::Bridge && !o.publish.is_empty() {
        Some(PortForwarders::bind_all(&o.publish)?)
    } else {
        None
    };

    let boot_opts = if o.network == NetworkMode::None {
        BootOptions { data_disk: true, shared_nat: Some(false), userspace_nat: Some(false), ..Default::default() }
    } else {
        BootOptions { data_disk: true, ..Default::default() }
    };
    let mut guest = Guest::boot(&boot_opts)?;
    let booted = t0.elapsed();
    setup_networking(&mut guest, &store, o.network)?;
    let sent = ensure_layers(&mut guest, &store, &image)?;
    let layers_ready = t0.elapsed();

    let mut env = image.config.env.clone();
    env.extend(o.env.iter().cloned());
    let id = new_id();
    let layers = layers_top_down(&image);
    let bridge = if o.network == NetworkMode::Bridge { Some(pick_raw_bridge(&id)?) } else { None };
    let extra_hosts = raw_extra_hosts(o.network);
    let net = match &bridge {
        Some(b) => NetConfig {
            bridge: &b.bridge,
            ip: b.ip,
            prefix: b.prefix,
            gateway: b.gateway,
            extra_hosts: &extra_hosts,
        },
        None => NetConfig { extra_hosts: &extra_hosts, ..NetConfig::default() },
    };
    let net_flag = match o.network {
        NetworkMode::Bridge => 0,
        NetworkMode::Host => run_flags::NET_HOST,
        NetworkMode::None => run_flags::NET_NONE,
    };
    let mut connector = Some(guest.connector());
    let target_ip = bridge.as_ref().map(|b| b.ip);
    let mut forwarders: Option<PortForwarders> = None;

    let req = RunRequest {
        id: &id,
        layers: &layers,
        argv: &argv,
        env: &env,
        cwd: o.workdir.as_deref().unwrap_or(&image.config.working_dir),
        user: o.user.as_deref().unwrap_or(&image.config.user),
        hostname: &id,
        flags: net_flag | if o.remove { run_flags::REMOVE } else { 0 },
        net,
    };
    let (mut stdout, mut stderr) = (io::stdout().lock(), io::stderr().lock());
    let result = guest.run_with_started(
        &req,
        || {
            if let (Some(bound), Some(ip), Some(conn)) = (pending_ports.take(), target_ip, connector.take()) {
                forwarders = Some(PortForwarders::start_with(
                    bound,
                    Arc::new(move |stream, guest_port| crate::daemon::ports::relay_raw_tcp(stream, &conn, ip, guest_port)),
                )?);
            }
            Ok(())
        },
        |stream, data| {
            let _ = match stream {
                Stream::Stdout => stdout.write_all(data),
                Stream::Stderr => stderr.write_all(data),
            };
        },
    );
    let _ = stdout.flush();
    drop((stdout, stderr));
    if let Some(f) = forwarders {
        f.stop();
    }
    if let Some(b) = &bridge {
        let _ = guest.remove_bridge(&b.bridge);
    }
    let shutdown = guest.shutdown();
    let r = result?;

    if o.timings {
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        eprintln!("kiri raw run timings");
        eprintln!("  VM boot                  {:7.1} ms", ms(booted));
        eprintln!("  layers ready ({sent} sent)    {:7.1} ms", ms(layers_ready - booted));
        eprintln!("  container start -> exit  {:7.2} ms  (guest: setup {:.2} ms, process {:.2} ms)",
            ms(r.total), ms(r.guest_setup), ms(r.guest_run));
        eprintln!("  total                    {:7.1} ms", ms(t0.elapsed()));
    }
    if let Err(e) = shutdown {
        eprintln!("kiri: shutdown: {e}");
    }
    std::process::exit(r.code);
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
    use std::sync::Arc;
    use std::time::Duration;

    use super::{NetworkMode, Options, PortForwarders, PortMapping, parse, parse_publish, pick_raw_bridge_with, raw_extra_hosts};

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn help_before_image_returns_none_while_help_after_image_stays_in_command() {
        assert_eq!(parse(&s(&["--help"])).unwrap(), None);
        assert_eq!(parse(&s(&["-h"])).unwrap(), None);
        assert_eq!(parse(&s(&["--rm", "--help"])).unwrap(), None);

        let with_cmd_help = parse(&s(&["--rm", "alpine:latest", "ls", "--help"])).unwrap().unwrap();
        assert!(with_cmd_help.remove);
        assert_eq!(with_cmd_help.image, "alpine:latest");
        assert_eq!(with_cmd_help.command, s(&["ls", "--help"]));

        let direct_help = parse(&s(&["alpine", "--help"])).unwrap().unwrap();
        assert_eq!(direct_help.image, "alpine");
        assert_eq!(direct_help.command, s(&["--help"]));

        let double_dash = parse(&s(&["--", "alpine", "-h"])).unwrap().unwrap();
        assert_eq!(
            double_dash,
            Options { image: "alpine".into(), command: s(&["-h"]), ..Options::default() }
        );

        assert!(parse(&[]).is_err());
        assert!(parse(&s(&["--unknown", "alpine"])).is_err());
    }

    #[test]
    fn parse_publish_and_network_flags() {
        // Default network mode is bridge.
        let def = parse(&s(&["alpine"])).unwrap().unwrap();
        assert_eq!(def.network, NetworkMode::Bridge);
        assert!(def.publish.is_empty());

        // Repeatable -p / --publish with host IP, IPv6, and /tcp forms.
        let pub_opts = parse(&s(&[
            "-p", "8080:80",
            "--publish", "0.0.0.0:8443:443/tcp",
            "-p=[::1]:9000:9000",
            "--publish=127.0.0.1:3000:3001",
            "nginx:alpine",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(pub_opts.network, NetworkMode::Bridge);
        assert_eq!(
            pub_opts.publish,
            vec![
                PortMapping { host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST), host_port: 8080, guest_port: 80 },
                PortMapping { host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED), host_port: 8443, guest_port: 443 },
                PortMapping { host_ip: IpAddr::V6(Ipv6Addr::LOCALHOST), host_port: 9000, guest_port: 9000 },
                PortMapping { host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST), host_port: 3000, guest_port: 3001 },
            ]
        );

        // --network / --net modes.
        assert_eq!(parse(&s(&["--network", "host", "alpine"])).unwrap().unwrap().network, NetworkMode::Host);
        assert_eq!(parse(&s(&["--net=none", "alpine"])).unwrap().unwrap().network, NetworkMode::None);
        assert_eq!(parse(&s(&["--network=bridge", "alpine"])).unwrap().unwrap().network, NetworkMode::Bridge);
        assert!(parse(&s(&["--network", "overlay", "alpine"])).is_err());

        // -p with --network none is rejected.
        assert!(parse(&s(&["--network", "none", "-p", "8080:80", "alpine"])).is_err());
        // Duplicate host binding is rejected.
        assert!(parse(&s(&["-p", "8080:80", "-p", "127.0.0.1:8080:81", "alpine"])).is_err());

        // Invalid publish specs are rejected.
        for bad in ["8080", "0:80", "8080:0", "abc:80", "8080:abc", "8080:80/udp", "8080:80/sctp", "badip:8080:80", "[::1:8080:80"] {
            assert!(parse_publish(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn pick_raw_bridge_chooses_valid_name_and_avoids_colliding_subnets() {
        let b = pick_raw_bridge_with("a1b2c3d4e5f6", || Some(([172, 18, 0, 0], 16)), |_| false).unwrap();
        assert_eq!(b.bridge, "kirira1b2");
        assert!(b.bridge.starts_with("kiri"), "must share agent's kiri* firewall and cleanup prefix");
        assert!(b.bridge.len() <= 15);
        assert_eq!(b.prefix, 16);
        assert_eq!(b.gateway, [172, 18, 0, 1]);
        assert_eq!(b.ip, [172, 18, 0, 2]);

        // Existing interface name collides and retries cleanly.
        let bumped = pick_raw_bridge_with("a1b2c3d4e5f6", || Some(([10, 89, 5, 0], 24)), |n| n == "kirira1b2").unwrap();
        assert_ne!(bumped.bridge, "kirira1b2");
        assert!(bumped.bridge.starts_with("kirir"));

        // Exhausted subnet pool returns an error instead of reusing an occupied range.
        assert!(pick_raw_bridge_with("a1b2", || None, |_| false).is_err());

        // Host aliases match daemon containers on bridge and host modes, and stay empty on none.
        assert!(raw_extra_hosts(NetworkMode::Bridge).iter().any(|h| h.ends_with("\thost.docker.internal")));
        assert!(raw_extra_hosts(NetworkMode::Bridge).iter().any(|h| h.ends_with("\tgateway.docker.internal")));
        assert!(raw_extra_hosts(NetworkMode::Host).iter().any(|h| h.ends_with("\thost.docker.internal")));
        assert!(raw_extra_hosts(NetworkMode::None).is_empty());
    }

    #[test]
    fn port_forwarder_relays_tcp_and_stops_cleanly() {
        // Local echo server standing in for the guest container listener.
        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            if let Ok((mut s, _)) = backend.accept() {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf) {
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });

        let front = TcpListener::bind("127.0.0.1:0").unwrap();
        let front_port = front.local_addr().unwrap().port();
        front.set_nonblocking(true).unwrap();
        let mapping = PortMapping { host_ip: IpAddr::V4(Ipv4Addr::LOCALHOST), host_port: front_port, guest_port: backend_port };
        let fwd = PortForwarders::start_with(
            vec![(front, mapping)],
            Arc::new(|mut client: TcpStream, guest_port: u16| {
                let mut target = TcpStream::connect((Ipv4Addr::LOCALHOST, guest_port))?;
                let mut req = [0u8; 64];
                let n = client.read(&mut req)?;
                target.write_all(&req[..n])?;
                let mut resp = [0u8; 64];
                let m = target.read(&mut resp)?;
                client.write_all(&resp[..m])?;
                Ok(())
            }),
        )
        .unwrap();

        let mut cli = TcpStream::connect((Ipv4Addr::LOCALHOST, front_port)).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        cli.write_all(b"ping-raw-net").unwrap();
        let mut got = [0u8; 32];
        let n = cli.read(&mut got).unwrap();
        assert_eq!(&got[..n], b"ping-raw-net");

        fwd.stop();
        server.join().unwrap();
    }

    #[test]
    fn ensure_layers_does_not_trust_or_evict_uncommitted_staging_without_send_layer() {
        use std::io::Write as _;

        let root = std::env::temp_dir().join(format!("kiri-run-staging-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = kiri_image::Store::open(&root).unwrap();
        store.use_native_checks();

        let tar = vec![0x5au8; 1024];
        let diff = kiri_image::store::sha256_digest(&tar);
        let mut lw = store.ingest().unwrap();
        lw.write_all(&tar).unwrap();
        let (layer_digest, layer_size) = lw.finish().unwrap();

        let cfg = serde_json::json!({
            "os": "linux",
            "architecture": "amd64",
            "config": {},
            "rootfs": {"type": "layers", "diff_ids": [&diff]},
        });
        let mut cw = store.ingest().unwrap();
        cw.write_all(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let (cfg_digest, _) = cw.finish().unwrap();

        let mut layer = kiri_image::Layer::new(
            layer_digest.clone(),
            layer_size,
            "application/vnd.oci.image.layer.v1.tar".into(),
        );
        layer.source = Some("registry.example/test".into());
        let img = kiri_image::archive::from_config("raw-staging:1".into(), &cfg_digest, &cfg, vec![layer]);
        store.put_image(img.clone()).unwrap();

        struct StubTarget {
            expected_digest: String,
            expected_diff: String,
            unpacked_len: u64,
            fail_send: bool,
            panic_on_send: bool,
            has_calls: usize,
            sent_calls: usize,
        }
        impl super::LayerSync for StubTarget {
            fn has_layer(&mut self, d: &str, w: &str) -> std::io::Result<bool> {
                self.has_calls += 1;
                Ok(d == self.expected_digest && w == self.expected_diff)
            }
            fn send_layer(&mut self, d: &str, w: &str, p: &std::path::Path) -> std::io::Result<u64> {
                assert!(!self.panic_on_send, "durable .done layer must not re-send");
                self.sent_calls += 1;
                if self.fail_send {
                    return Err(std::io::Error::other("simulated aborted send_layer"));
                }
                assert_eq!(d, self.expected_digest);
                assert_eq!(w, self.expected_diff);
                assert!(p.is_file());
                Ok(self.unpacked_len)
            }
        }

        // Guest reports `has_layer == true` for an uncommitted `.staging` marker,
        // while `images.json` has `diff_id: None`. `ensure_layers_with` must NOT
        // skip `send_layer`: failing `send_layer` leaves the host blob intact and
        // `diff_id: None`; succeeding `send_layer` promotes `.done`, marks `diff_id`,
        // and evicts the host blob. Once committed in `images.json`, a second call
        // skips `send_layer` (`sent == 0`).
        let mut fail_target = StubTarget {
            expected_digest: layer_digest.clone(),
            expected_diff: diff.clone(),
            unpacked_len: tar.len() as u64,
            fail_send: true,
            panic_on_send: false,
            has_calls: 0,
            sent_calls: 0,
        };
        let err = super::ensure_layers_with(&store, &img, &mut fail_target).unwrap_err();
        assert!(err.to_string().contains("simulated aborted send_layer"));
        assert_eq!(fail_target.has_calls, 0);
        assert!(store.has_blob(&layer_digest, layer_size));
        assert_eq!(store.find("raw-staging:1").unwrap().unwrap().layers[0].diff_id, None);

        let mut ok_target = StubTarget {
            expected_digest: layer_digest.clone(),
            expected_diff: diff.clone(),
            unpacked_len: tar.len() as u64,
            fail_send: false,
            panic_on_send: false,
            has_calls: 0,
            sent_calls: 0,
        };
        let sent = super::ensure_layers_with(&store, &img, &mut ok_target).unwrap();
        assert_eq!(sent, 1);
        assert_eq!(ok_target.sent_calls, 1);
        let updated = store.find("raw-staging:1").unwrap().unwrap();
        assert_eq!(updated.layers[0].diff_id.as_deref(), Some(diff.as_str()));
        assert!(!store.blob_path(&layer_digest).unwrap().exists());

        let mut durable_target = StubTarget {
            expected_digest: layer_digest.clone(),
            expected_diff: diff.clone(),
            unpacked_len: tar.len() as u64,
            fail_send: false,
            panic_on_send: true,
            has_calls: 0,
            sent_calls: 0,
        };
        let sent_after = super::ensure_layers_with(&store, &updated, &mut durable_target).unwrap();
        assert_eq!(sent_after, 0);
        assert_eq!(durable_target.has_calls, 1);
        assert_eq!(durable_target.sent_calls, 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}
