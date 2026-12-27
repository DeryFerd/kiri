//! A self-contained userspace Ethernet / ARP / DHCP / ICMP / UDP / TCP NAT
//! stack for the VM's network card.
//!
//! Runs completely unprivileged on macOS (no root and no restricted
//! `com.apple.vm.networking` entitlement), answers DHCP in < 1 ms on
//! `192.168.64.2/24` (gateway `192.168.64.1`), and forwards TCP, UDP, DNS,
//! and ICMP echo traffic using standard macOS sockets.
//!
//! It deals in Ethernet frames only. How frames reach the guest is a
//! [`GuestLink`]: the hvf backend's own virtio-net device, or, on the
//! Virtualization.framework backend, a datagram socket pair whose other end
//! is a `VZFileHandleNetworkDeviceAttachment` ([`SocketLink`]). The latter
//! gives the VM a network card without macOS InternetSharing, so nothing
//! claims the Mac's port 53 and every protocol, UDP included, gets out (#1467).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::DnsResolver;
use crate::qos::with_fast_cores;

const ETH_HLEN: usize = 14;
const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_ARP: u16 = 0x0806;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

pub const GW_IP: [u8; 4] = [192, 168, 64, 1];
pub const GUEST_IP: [u8; 4] = [192, 168, 64, 2];
const SUBNET_MASK: [u8; 4] = [255, 255, 255, 0];
const GW_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x01];

const TCP_MSS: usize = 1460;
const TCP_RECV_WIN: u16 = 65535;
/// RFC 7323 Window Scale shift advertised when the guest offers WScale on SYN.
/// Shift 2 scales 16-bit window values up to 262,140 bytes (`MAX_TCP_TO_HOST`).
const TCP_OUR_WSCALE: u8 = 2;
const TCP_MAX_INFLIGHT: usize = 1024 * 1024;
const MAX_UDP_PAYLOAD: usize = 1472;
const MAX_UDP_FLOWS: usize = 2048;
const MAX_UDP_RECV_PER_TICK: usize = 64;
const MAX_TCP_FLOWS: usize = 1024;
const MAX_TCP_TO_HOST: usize = 256 * 1024;
const RX_DATA_CAP: usize = 1024;
const RX_CTRL_CAP: usize = 4096;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_RETX_INTERVAL: Duration = Duration::from_millis(250);
const TCP_PERSIST_INTERVAL: Duration = Duration::from_millis(500);
const TCP_ZERO_WIN_TIMEOUT: Duration = Duration::from_secs(120);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_UNACKED_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_FIN_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FRAG_ENTRIES: usize = 32;
const MAX_FRAG_BYTES: usize = 256 * 1024;
const FRAG_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_WORKERS: usize = 4;
const DNS_QUEUE_CAP: usize = 64;

/// Refcount incremented by the daemon while a container publishes host port 53
/// so userspace NAT skips host loopback DNS (`127.0.0.1`/`::1`) and prevents a
/// relay loop (#760).
static SKIP_LOOPBACK_DNS_REFS: AtomicUsize = AtomicUsize::new(0);

pub fn enter_skip_loopback_dns() {
    SKIP_LOOPBACK_DNS_REFS.fetch_add(1, Ordering::Relaxed);
}

pub fn leave_skip_loopback_dns() {
    let _ = SKIP_LOOPBACK_DNS_REFS.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_sub(1)));
}

fn udp_idle_timeout(remote_port: u16) -> Duration {
    if remote_port == 53 {
        UDP_DNS_IDLE_TIMEOUT
    } else {
        UDP_IDLE_TIMEOUT
    }
}

pub fn parse_mac(s: &str) -> io::Result<[u8; 6]> {
    let mut mac = [0u8; 6];
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("bad MAC address: {s}")));
    }
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("bad MAC octet: {p}")))?;
    }
    Ok(mac)
}

/// Parses `/etc/resolv.conf` content for the host's upstream DNS server.
/// Respects host loopback resolvers when `allow_loopback` is true (i.e.
/// `KIRI_HOST_LOOPBACK` is on and no container publishes host port 53), skips
/// link-local IPv6 addresses (`fe80::/10` need an interface scope), and falls
/// back to 1.1.1.1 only when no usable nameserver is configured.
fn read_host_dns_from(s: &str, allow_loopback: bool) -> IpAddr {
    let mut first_v6: Option<Ipv6Addr> = None;
    for line in s.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("nameserver") else { continue };
        let token = rest.split_whitespace().next().unwrap_or("");
        if let Ok(ip) = token.parse::<Ipv4Addr>() {
            if !ip.is_unspecified() && ip.octets() != GW_IP && (allow_loopback || !ip.is_loopback()) {
                return IpAddr::V4(ip);
            }
        } else if first_v6.is_none()
            && !token.contains('%')
            && let Ok(ip6) = token.parse::<Ipv6Addr>()
            && !ip6.is_unspecified()
            && !ip6.is_unicast_link_local()
            && (allow_loopback || !ip6.is_loopback())
        {
            first_v6 = Some(ip6);
        }
    }
    first_v6.map_or(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), IpAddr::V6)
}

fn read_host_dns_ip(allow_loopback: bool) -> IpAddr {
    match std::fs::read_to_string("/etc/resolv.conf") {
        Ok(s) => read_host_dns_from(&s, allow_loopback),
        Err(_) => IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    }
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u16::from_be_bytes([src[0], src[1]]) as u32;
    sum += u16::from_be_bytes([src[2], src[3]]) as u32;
    sum += u16::from_be_bytes([dst[0], dst[1]]) as u32;
    sum += u16::from_be_bytes([dst[2], dst[3]]) as u32;
    sum += proto as u32;
    sum += payload.len() as u32;
    let mut i = 0;
    while i + 1 < payload.len() {
        sum += u16::from_be_bytes([payload[i], payload[i + 1]]) as u32;
        i += 2;
    }
    if i < payload.len() {
        sum += (payload[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_eth_ipv4(dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + payload.len();
    let mut frame = Vec::with_capacity(ETH_HLEN + total_len);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&GW_MAC);
    frame.extend_from_slice(&ETH_P_IPV4.to_be_bytes());

    let ip_start = frame.len();
    frame.push(0x45); // IPv4, IHL=5
    frame.push(0); // DSCP/ECN
    frame.extend_from_slice(&(total_len as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // ID
    frame.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    frame.push(64); // TTL
    frame.push(proto);
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    let csum = ip_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_udp_frame(dst_mac: [u8; 6], src_ip: [u8; 4], src_port: u16, dst_ip: [u8; 4], dst_port: u16, data: &[u8]) -> Vec<u8> {
    let udp_len = (8 + data.len()) as u16;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(data);
    let mut csum = transport_checksum(src_ip, dst_ip, IPPROTO_UDP, &udp);
    if csum == 0 {
        csum = 0xffff;
    }
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(dst_mac, src_ip, dst_ip, IPPROTO_UDP, &udp)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_frame(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss_opt: bool,
    data: &[u8],
) -> Vec<u8> {
    build_tcp_frame_opts(dst_mac, src_ip, src_port, dst_ip, dst_port, seq, ack, flags, window, mss_opt, None, data)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_frame_opts(
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    mss_opt: bool,
    wscale_opt: Option<u8>,
    data: &[u8],
) -> Vec<u8> {
    let hdr_len = 20 + if mss_opt { 4 } else { 0 } + if wscale_opt.is_some() { 4 } else { 0 };
    let mut tcp = Vec::with_capacity(hdr_len + data.len());
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(((hdr_len / 4) as u8) << 4);
    tcp.push(flags);
    tcp.extend_from_slice(&window.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes()); // checksum
    tcp.extend_from_slice(&0u16.to_be_bytes()); // urgent
    if mss_opt {
        tcp.extend_from_slice(&[2, 4, (TCP_MSS >> 8) as u8, (TCP_MSS & 0xff) as u8]);
    }
    if let Some(ws) = wscale_opt {
        // NOP (1) + Window Scale (kind=3, len=3, shift=ws) keeps 32-bit alignment.
        tcp.extend_from_slice(&[1, 3, 3, ws.min(14)]);
    }
    tcp.extend_from_slice(data);
    let csum = transport_checksum(src_ip, dst_ip, IPPROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(dst_mac, src_ip, dst_ip, IPPROTO_TCP, &tcp)
}

fn set_cloexec(fd: RawFd) {
    // SAFETY: valid owned fd.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFD);
        if fl >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
        }
    }
}

fn make_nonblock_sock(domain: libc::c_int, ty: libc::c_int, proto: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: standard POSIX socket creation.
    let fd = unsafe { libc::socket(domain, ty, proto) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    set_cloexec(fd);
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    Ok(owned)
}

fn connect_sock_ip(fd: RawFd, ip: IpAddr, port: u16) -> libc::c_int {
    match ip {
        IpAddr::V4(v4) => {
            let sa = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        IpAddr::V6(v6) => {
            let sa = libc::sockaddr_in6 {
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: port.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: v6.octets() },
                sin6_scope_id: 0,
            };
            unsafe {
                libc::connect(
                    fd,
                    (&sa as *const libc::sockaddr_in6).cast(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    }
}

fn make_wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [r.as_raw_fd(), w.as_raw_fd()] {
        set_cloexec(fd);
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    Ok((r, w))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    guest_ip: [u8; 4],
    guest_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Connecting,
    Established,
    FinSent,
    Closed,
}

/// Monotonic generation ID for `TcpFlow` so stale poll revents can never
/// match a replacement flow even if the OS recycles the exact same `RawFd`.
static NEXT_TCP_FLOW_ID: AtomicU64 = AtomicU64::new(1);

fn next_tcp_flow_id() -> u64 {
    NEXT_TCP_FLOW_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Default)]
struct TcpDnsState {
    rx_buf: Vec<u8>,
    tx_buf: VecDeque<u8>,
    queries_served: u8,
    in_flight: bool,
    closing: bool,
}

const MAX_TCP_DNS_RX: usize = 4096 + 2;
const TCP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

struct TcpFlow {
    id: u64,
    fd: Option<OwnedFd>,
    tcp_dns: Option<TcpDnsState>,
    state: TcpState,
    /// Next sequence number we will send to the guest.
    host_seq: u32,
    /// Highest sequence number ACKed by the guest.
    host_ack_from_guest: u32,
    /// Next sequence number we expect from the guest.
    guest_rcv_nxt: u32,
    /// Guest's advertised receive window (scaled if negotiated).
    guest_win: usize,
    /// Negotiated peer TCP MSS (clamped to `64..=TCP_MSS`, default `536` per RFC 879
    /// when absent on SYN, and lowered on ICMP Fragmentation Needed).
    mss: usize,
    guest_wscale: u8,
    /// Host receive window scale shift advertised in SYN+ACK (`0` if unscaled).
    host_wscale: u8,
    /// Bytes received from guest waiting to be written to host socket.
    to_host: VecDeque<u8>,
    /// Unacknowledged bytes sent to guest (starts after any unacked SYN).
    unacked: VecDeque<u8>,
    /// `Some(isn)` while our `SYN+ACK` has not yet been ACKed by the guest.
    syn_ack_seq: Option<u32>,
    guest_fin: bool,
    host_fin_seq: Option<u32>,
    host_fin_acked: bool,
    /// Set once `write(fd)` hits `EPIPE`/`ECONNRESET`: further guest upload
    /// bytes are ACKed & discarded while the poll worker finishes draining
    /// unread peer response bytes (e.g. HTTP 413) until EOF (`FIN`) or read error.
    host_write_closed: bool,
    /// Most recent receive window advertised to the guest (raw wire `u16`).
    last_rx_win: u16,
    last_tx: Instant,
    /// Timestamp anchoring the retransmission timer for the oldest unacked
    /// segment (only reset on forward ACK progress or retransmit, never when
    /// appending new outbound segments).
    retransmit_at: Instant,
    /// Consecutive duplicate ACKs received while `unacked` is non-empty.
    dup_acks: u8,
    /// Last time `unacked` became empty or made forward ACK progress.
    last_ack_progress: Instant,
    /// When the guest first advertised `guest_win == 0` (cleared when > 0).
    zero_win_since: Option<Instant>,
    /// Last time we sent a zero-window persist probe (`seq = host_seq - 1`).
    last_persist_probe: Instant,
    last_active: Instant,
}

fn tcp_recv_win(flow: &TcpFlow) -> u16 {
    let room = MAX_TCP_TO_HOST.saturating_sub(flow.to_host.len());
    (room >> flow.host_wscale).min(TCP_RECV_WIN as usize) as u16
}

fn tcp_syn_wscale_opt(flow: &TcpFlow) -> Option<u8> {
    (flow.host_wscale > 0).then_some(flow.host_wscale)
}

/// Drains `flow.to_host` into the host socket; returns `(reset, win_update_ack)`.
/// When a previously advertised small/zero receive window reopens to at least
/// one MSS (or empties), emits a pure ACK so guest uploads never stall.
fn drain_tcp_and_maybe_ack(guest_mac: [u8; 6], k: FlowKey, flow: &mut TcpFlow) -> (bool, Option<Vec<u8>>) {
    if drain_tcp_to_host(flow) {
        return (true, None);
    }
    let after_win = tcp_recv_win(flow);
    let prev_bytes = (flow.last_rx_win as usize) << flow.host_wscale;
    let after_bytes = (after_win as usize) << flow.host_wscale;
    let reopened = prev_bytes < TCP_MSS && (after_bytes >= TCP_MSS || (flow.to_host.is_empty() && after_win > flow.last_rx_win));
    if reopened {
        flow.last_rx_win = after_win;
        let ack = build_tcp_frame(
            guest_mac,
            k.remote_ip,
            k.remote_port,
            k.guest_ip,
            k.guest_port,
            flow.host_seq,
            flow.guest_rcv_nxt,
            TCP_ACK,
            after_win,
            false,
            &[],
        );
        return (false, Some(ack));
    }
    (false, None)
}

struct UdpFlow {
    fd: OwnedFd,
    /// Destination IP to spoof as source when replying (e.g. `GW_IP` for DNS).
    reply_src_ip: [u8; 4],
    reply_src_port: u16,
    /// Real host/remote peer IP and port this flow is connected to; replies from
    /// any other sender are dropped.
    expected_peer_ip: IpAddr,
    expected_peer_port: u16,
    last_active: Instant,
}

fn udp_reply_matches_peer_storage(
    from: &libc::sockaddr_storage,
    from_len: libc::socklen_t,
    expected_ip: IpAddr,
    expected_port: u16,
) -> bool {
    match expected_ip {
        IpAddr::V4(v4) => {
            if (from_len as usize) < std::mem::size_of::<libc::sockaddr_in>()
                || from.ss_family != libc::AF_INET as libc::sa_family_t
            {
                return false;
            }
            // SAFETY: checked family and length above.
            let sa = unsafe { &*(from as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>() };
            sa.sin_addr.s_addr.to_ne_bytes() == v4.octets() && u16::from_be(sa.sin_port) == expected_port
        }
        IpAddr::V6(v6) => {
            if (from_len as usize) < std::mem::size_of::<libc::sockaddr_in6>()
                || from.ss_family != libc::AF_INET6 as libc::sa_family_t
            {
                return false;
            }
            // SAFETY: checked family and length above.
            let sa = unsafe { &*(from as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>() };
            sa.sin6_addr.s6_addr == v6.octets() && u16::from_be(sa.sin6_port) == expected_port
        }
    }
}

/// Rewrites the ICMP identifier on Echo Reply (`type == 0`) while preserving
/// bytes 4..6 (unused / next-hop MTU) on ICMP error replies (`type == 3`, `11`, etc.).
fn rewrite_icmp_reply(icmp_slice: &[u8], guest_id: u16) -> Option<Vec<u8>> {
    if icmp_slice.len() < 8 {
        return None;
    }
    let mut reply = icmp_slice.to_vec();
    if reply[0] == 0 {
        reply[4..6].copy_from_slice(&guest_id.to_be_bytes());
    }
    reply[2] = 0;
    reply[3] = 0;
    let csum = ip_checksum(&reply);
    reply[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(reply)
}

struct IcmpFlow {
    fd: OwnedFd,
    guest_ip: [u8; 4],
    remote_ip: [u8; 4],
    guest_id: u16,
    last_active: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragKey {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ip_id: u16,
    proto: u8,
}

struct FragEntry {
    /// Non-overlapping `(offset, payload)` chunks buffered so far.
    chunks: Vec<(usize, Vec<u8>)>,
    first_ihl: Option<usize>,
    max_end: usize,
    total_len: Option<usize>,
    stored_bytes: usize,
    created: Instant,
}

#[derive(Default)]
struct FragTable {
    entries: HashMap<FragKey, FragEntry>,
    total_bytes: usize,
}

impl FragTable {
    fn reap(&mut self, now: Instant) {
        let mut freed = 0usize;
        self.entries.retain(|_, e| {
            let keep = now.saturating_duration_since(e.created) < FRAG_TIMEOUT;
            if !keep {
                freed += e.stored_bytes;
            }
            keep
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    /// Inserts one IPv4 fragment. Returns `Some(reassembled_payload)` once every
    /// byte in `[0..total_len)` has arrived without gaps. Enforces strict entry,
    /// byte, and RFC 791 `65535 - first_ihl` length bounds.
    fn insert(&mut self, key: FragKey, ihl: usize, frag_off: usize, mf: bool, data: &[u8], now: Instant) -> Option<Vec<u8>> {
        if data.is_empty() || !(20..=60).contains(&ihl) {
            return None;
        }
        // RFC 791: non-final fragments must be 8-byte multiples.
        if mf && !data.len().is_multiple_of(8) {
            return None;
        }
        let end = frag_off.checked_add(data.len())?;
        let preliminary_max = 65_535usize.saturating_sub(if frag_off == 0 { ihl } else { 20 });
        if end > preliminary_max {
            return None;
        }
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= MAX_FRAG_ENTRIES {
                self.reap(now);
            }
            if self.entries.len() >= MAX_FRAG_ENTRIES
                && let Some(oldest) = self.entries.iter().min_by_key(|(_, e)| e.created).map(|(&k, _)| k)
                && let Some(removed) = self.entries.remove(&oldest)
            {
                self.total_bytes = self.total_bytes.saturating_sub(removed.stored_bytes);
            }
        }
        if self.total_bytes.saturating_add(data.len()) > MAX_FRAG_BYTES {
            self.reap(now);
            if self.total_bytes.saturating_add(data.len()) > MAX_FRAG_BYTES {
                return None;
            }
        }
        let entry = self.entries.entry(key).or_insert_with(|| FragEntry {
            chunks: Vec::new(),
            first_ihl: None,
            max_end: 0,
            total_len: None,
            stored_bytes: 0,
            created: now,
        });
        // Reject overlapping or duplicate fragment offsets cleanly (RFC 5722).
        for (off, existing) in &entry.chunks {
            let ex_end = off + existing.len();
            if frag_off < ex_end && end > *off {
                if let Some(removed) = self.entries.remove(&key) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.stored_bytes);
                }
                return None;
            }
        }
        let effective_first_ihl = if frag_off == 0 { Some(ihl) } else { entry.first_ihl };
        let new_max_end = entry.max_end.max(end);
        if let Some(f_ihl) = effective_first_ihl
            && new_max_end > 65_535usize.saturating_sub(f_ihl)
        {
            if let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.stored_bytes);
            }
            return None;
        }
        if !mf {
            if let Some(prev) = entry.total_len
                && prev != end
            {
                if let Some(removed) = self.entries.remove(&key) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.stored_bytes);
                }
                return None;
            }
            entry.total_len = Some(end);
        }
        if frag_off == 0 {
            entry.first_ihl = Some(ihl);
        }
        entry.max_end = new_max_end;
        entry.chunks.push((frag_off, data.to_vec()));
        entry.stored_bytes += data.len();
        self.total_bytes += data.len();

        let total = entry.total_len?;
        if entry.stored_bytes != total {
            return None;
        }
        let mut removed = self.entries.remove(&key)?;
        self.total_bytes = self.total_bytes.saturating_sub(removed.stored_bytes);
        removed.chunks.sort_unstable_by_key(|(off, _)| *off);
        let mut cursor = 0usize;
        let mut out = Vec::with_capacity(total);
        for (off, chunk) in removed.chunks {
            if off != cursor {
                return None;
            }
            out.extend_from_slice(&chunk);
            cursor += chunk.len();
        }
        (cursor == total).then_some(out)
    }
}

enum DnsJob {
    Udp { src_ip: [u8; 4], src_port: u16, query: Vec<u8>, allow_host_loopback: bool, skip_loopback_53: bool, reset_gen: u64 },
    TcpQuery { key: FlowKey, flow_id: u64, query: Vec<u8>, allow_host_loopback: bool, skip_loopback_53: bool },
}

struct DnsQueue {
    jobs: VecDeque<DnsJob>,
    stop: bool,
}

/// Bounded 4-worker DNS pool handling `GW_IP:53` (UDP and complete TCP queries)
/// through the daemon's split-horizon macOS resolver (`scutil --dns`,
/// `/etc/resolver`, Happy-Eyeballs failover, DoH/DoT fallback) without
/// blocking `kiri-net-io` or holding workers on idle guest TCP connections.
struct DnsPool {
    queue: Arc<(Mutex<DnsQueue>, Condvar)>,
}

impl DnsPool {
    fn spawn(resolver: DnsResolver, host: Weak<NetHost>, fast_cores: bool) -> io::Result<Self> {
        let pool = Self {
            queue: Arc::new((Mutex::new(DnsQueue { jobs: VecDeque::new(), stop: false }), Condvar::new())),
        };
        for idx in 0..DNS_WORKERS {
            let q = Arc::clone(&pool.queue);
            let res = resolver.clone();
            let h = Weak::clone(&host);
            thread::Builder::new().name(format!("kiri-dns-nat-{idx}")).spawn(with_fast_cores(fast_cores, move || {
                loop {
                    let job = {
                        let mut g = q.0.lock().unwrap_or_else(|e| e.into_inner());
                        while g.jobs.is_empty() && !g.stop {
                            g = q.1.wait(g).unwrap_or_else(|e| e.into_inner());
                        }
                        if g.stop {
                            break;
                        }
                        g.jobs.pop_front()
                    };
                    let Some(job) = job else { continue };
                    match job {
                        DnsJob::Udp { src_ip, src_port, query, allow_host_loopback, skip_loopback_53, reset_gen } => {
                            let Some(reply) = (res.0)(&query, allow_host_loopback, skip_loopback_53) else { continue };
                            let Some(host) = h.upgrade() else { break };
                            if host.stop.load(Ordering::Acquire) {
                                break;
                            }
                            let wire = truncate_udp_dns_if_needed(&query, reply);
                            let mut g = host.state();
                            if g.reset_gen != reset_gen {
                                continue;
                            }
                            let frame = build_udp_frame(g.guest_mac, GW_IP, 53, src_ip, src_port, &wire);
                            g.push_rx(frame);
                            drop(g);
                            host.wake();
                        }
                        DnsJob::TcpQuery { key, flow_id, query, allow_host_loopback, skip_loopback_53 } => {
                            let reply = (res.0)(&query, allow_host_loopback, skip_loopback_53);
                            let Some(host) = h.upgrade() else { break };
                            if host.stop.load(Ordering::Acquire) {
                                break;
                            }
                            {
                                let mut g = host.state();
                                if let Some(flow) = g.tcp.get_mut(&key)
                                    && flow.id == flow_id
                                    && let Some(dns) = flow.tcp_dns.as_mut()
                                {
                                    dns.in_flight = false;
                                    if let Some(reply) = reply
                                        && let Ok(rlen) = u16::try_from(reply.len())
                                    {
                                        dns.tx_buf.extend(rlen.to_be_bytes());
                                        dns.tx_buf.extend(reply);
                                    } else {
                                        dns.closing = true;
                                    }
                                    g.pump_tcp_dns(key);
                                }
                            }
                            host.wake();
                        }
                    }
                }
            }))?;
        }
        Ok(pool)
    }

    fn submit(&self, job: DnsJob) -> bool {
        let mut g = self.queue.0.lock().unwrap_or_else(|e| e.into_inner());
        if g.stop || g.jobs.len() >= DNS_QUEUE_CAP {
            return false;
        }
        g.jobs.push_back(job);
        self.queue.1.notify_one();
        true
    }

    fn shutdown(&self) {
        let mut g = self.queue.0.lock().unwrap_or_else(|e| e.into_inner());
        g.stop = true;
        g.jobs.clear();
        self.queue.1.notify_all();
    }
}

impl Drop for DnsPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn skip_dns_name(msg: &[u8], mut i: usize) -> Option<usize> {
    let mut labels = 0usize;
    while let Some(&len) = msg.get(i) {
        if len == 0 {
            return Some(i + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return (i + 2 <= msg.len()).then_some(i + 2);
        }
        if len > 63 || labels >= 128 {
            return None;
        }
        i = i.checked_add(1 + len as usize)?;
        if i > msg.len() {
            return None;
        }
        labels += 1;
    }
    None
}

/// Returns the client's UDP DNS payload limit: classic 512 bytes unless the
/// query carries an EDNS0 OPT record (RFC 6891), clamped to `512..=MAX_UDP_PAYLOAD`.
fn query_udp_payload_limit(query: &[u8]) -> usize {
    if query.len() < 12 {
        return 512;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let ancount = u16::from_be_bytes([query[6], query[7]]) as usize;
    let nscount = u16::from_be_bytes([query[8], query[9]]) as usize;
    let arcount = u16::from_be_bytes([query[10], query[11]]) as usize;
    if arcount == 0 {
        return 512;
    }
    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(query, off) else { return 512 };
        off = next.saturating_add(4);
        if off > query.len() {
            return 512;
        }
    }
    for _ in 0..(ancount + nscount) {
        let Some(next) = skip_dns_name(query, off) else { return 512 };
        if next + 10 > query.len() {
            return 512;
        }
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        off = next + 10 + rdlen;
        if off > query.len() {
            return 512;
        }
    }
    for _ in 0..arcount {
        let Some(next) = skip_dns_name(query, off) else { return 512 };
        if next + 10 > query.len() {
            return 512;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rclass = u16::from_be_bytes([query[next + 2], query[next + 3]]) as usize;
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        if rtype == 41 {
            return rclass.clamp(512, MAX_UDP_PAYLOAD);
        }
        off = next + 10 + rdlen;
        if off > query.len() {
            return 512;
        }
    }
    512
}

/// If a resolved DNS reply exceeds the client's advertised UDP limit (512 bytes
/// classic or EDNS0 UDP payload size capped at `MAX_UDP_PAYLOAD`), returns a
/// valid RFC 1035 truncated (`TC=1`) header+question so the guest retries over TCP.
fn truncate_udp_dns_if_needed(query: &[u8], reply: Vec<u8>) -> Vec<u8> {
    let limit = query_udp_payload_limit(query);
    if reply.len() <= limit {
        return reply;
    }
    let mut end = 12usize;
    if query.len() >= 12
        && u16::from_be_bytes([query[4], query[5]]) >= 1
        && let Some(qname_end) = skip_dns_name(query, 12)
        && qname_end + 4 <= query.len()
        && qname_end + 4 <= limit
    {
        end = qname_end + 4;
    }
    let mut out = if end <= query.len() && end >= 12 {
        query[..end].to_vec()
    } else if reply.len() >= 12 {
        reply[..12].to_vec()
    } else {
        return reply;
    };
    let q_b2 = query.get(2).copied().unwrap_or(0);
    let q_b3 = query.get(3).copied().unwrap_or(0);
    let r_b2 = reply.get(2).copied().unwrap_or(q_b2);
    let r_b3 = reply.get(3).copied().unwrap_or(0);
    out[2] = 0x82 | (r_b2 & 0x79); // QR=1, TC=1, keep Opcode + RD, clear AA
    out[3] = 0x80 | (r_b3 & 0x1f) | (q_b3 & 0x10); // RA=1, keep CD + RCODE
    out[4..6].copy_from_slice(&(if end > 12 { 1u16 } else { 0u16 }).to_be_bytes());
    out[6..12].fill(0);
    out
}

struct NetState {
    guest_mac: [u8; 6],
    host_loopback: bool,
    /// Predicate returning true for host loopback ports serving the container-domain
    /// router (`domains::routes`), which must never be reached via the gateway rewrite.
    router_port: Option<fn(u16) -> bool>,
    dns_pool: Option<Arc<DnsPool>>,
    frags: FragTable,
    rx_frames: VecDeque<Vec<u8>>,
    tcp: HashMap<FlowKey, TcpFlow>,
    udp: HashMap<FlowKey, UdpFlow>,
    icmp: Vec<IcmpFlow>,
    isn_counter: u32,
    /// Incremented on `NetHost::reset()` so in-flight DNS pool replies from
    /// before a guest virtio-net device reset are dropped instead of enqueued.
    reset_gen: u64,
}

/// Resolves the host socket destination IP for a guest UDP/TCP packet, or
/// returns `None` when the destination is refused (#1527):
/// - Port 0 is never forwarded.
/// - Gateway port 53 (UDP/TCP DNS) forwards to the host's upstream DNS server
///   (skipping loopback resolvers when `host_loopback` is off or when a
///   container publishes host port 53).
/// - Other gateway ports rewrite to `127.0.0.1` only when `host_loopback` is
///   enabled (`KIRI_HOST_LOOPBACK`) and the port is not served by the
///   container-domain router (`router_port`).
/// - Direct loopback (`127.0.0.0/8`) and unspecified (`0.0.0.0`) destinations
///   on the VM interface are always refused so raw frames cannot bypass
///   `KIRI_HOST_LOOPBACK=off`.
#[cfg(test)]
fn resolve_nat_dst(dst_ip: [u8; 4], dst_port: u16, host_loopback: bool, dns: impl FnOnce() -> [u8; 4]) -> Option<[u8; 4]> {
    match resolve_nat_dst_ip(dst_ip, dst_port, host_loopback, None, || IpAddr::V4(Ipv4Addr::from(dns()))) {
        Some(IpAddr::V4(v4)) => Some(v4.octets()),
        _ => None,
    }
}

fn resolve_nat_dst_ip(
    dst_ip: [u8; 4],
    dst_port: u16,
    host_loopback: bool,
    router_port: Option<fn(u16) -> bool>,
    dns: impl FnOnce() -> IpAddr,
) -> Option<IpAddr> {
    if dst_port == 0 {
        return None;
    }
    if dst_ip == GW_IP {
        if dst_port == 53 {
            return Some(dns());
        }
        if !host_loopback || router_port.is_some_and(|f| f(dst_port)) {
            return None;
        }
        return Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let addr = Ipv4Addr::from(dst_ip);
    if addr.is_loopback() || addr.is_unspecified() {
        return None;
    }
    Some(IpAddr::V4(addr))
}

impl NetState {
    fn push_rx(&mut self, frame: Vec<u8>) {
        if self.rx_frames.len() < RX_DATA_CAP {
            self.rx_frames.push_back(frame);
        }
    }

    /// Queues control frames (ARP, DHCP, TCP SYN+ACK, FIN, RST, pure ACK) with
    /// headroom above `RX_DATA_CAP` so burst downloads cannot drop control state.
    fn push_rx_control(&mut self, frame: Vec<u8>) {
        if self.rx_frames.len() < RX_CTRL_CAP {
            self.rx_frames.push_back(frame);
        }
    }

    fn next_isn(&mut self) -> u32 {
        self.isn_counter = self.isn_counter.wrapping_add(0x0101_0001);
        self.isn_counter
    }

    fn handle_tx_frame(&mut self, frame: &[u8]) {
        if frame.len() < ETH_HLEN {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_P_ARP => self.handle_arp(&frame[ETH_HLEN..]),
            ETH_P_IPV4 => self.handle_ipv4(&frame[ETH_HLEN..]),
            _ => {}
        }
    }

    fn handle_arp(&mut self, arp: &[u8]) {
        if arp.len() < 28 {
            return;
        }
        let op = u16::from_be_bytes([arp[6], arp[7]]);
        if op != 1 {
            return; // only ARP Request
        }
        let sender_mac: [u8; 6] = arp[8..14].try_into().unwrap();
        let sender_ip: [u8; 4] = arp[14..18].try_into().unwrap();
        let target_ip: [u8; 4] = arp[24..28].try_into().unwrap();
        if target_ip != GW_IP {
            return;
        }
        let mut reply = Vec::with_capacity(42);
        reply.extend_from_slice(&sender_mac);
        reply.extend_from_slice(&GW_MAC);
        reply.extend_from_slice(&ETH_P_ARP.to_be_bytes());
        reply.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
        reply.extend_from_slice(&ETH_P_IPV4.to_be_bytes());
        reply.push(6);
        reply.push(4);
        reply.extend_from_slice(&2u16.to_be_bytes()); // ARP Reply
        reply.extend_from_slice(&GW_MAC);
        reply.extend_from_slice(&GW_IP);
        reply.extend_from_slice(&sender_mac);
        reply.extend_from_slice(&sender_ip);
        self.push_rx_control(reply);
    }

    fn handle_ipv4(&mut self, pkt: &[u8]) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > pkt.len() || ip_checksum(&pkt[..ihl]) != 0 {
            return;
        }
        let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        let mf = (flags_frag & 0x2000) != 0;
        let frag_off = ((flags_frag & 0x1fff) as usize) * 8;
        let proto = pkt[9];
        let src_ip: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst_ip: [u8; 4] = pkt[16..20].try_into().unwrap();
        let body = &pkt[ihl..total_len];

        if mf || frag_off != 0 {
            // Reassemble fragmented UDP/ICMP packets cleanly so non-zero offset
            // fragments are never misparsed as fresh transport headers. Drop
            // fragmented TCP (MSS 1460 fits in one frame).
            if proto != IPPROTO_UDP && proto != IPPROTO_ICMP {
                return;
            }
            let key = FragKey { src_ip, dst_ip, ip_id, proto };
            if let Some(full) = self.frags.insert(key, ihl, frag_off, mf, body, Instant::now()) {
                match proto {
                    IPPROTO_UDP => self.handle_udp(src_ip, dst_ip, &full),
                    IPPROTO_ICMP => self.handle_icmp(src_ip, dst_ip, &full),
                    _ => {}
                }
            }
            return;
        }

        match proto {
            IPPROTO_UDP => self.handle_udp(src_ip, dst_ip, body),
            IPPROTO_TCP => self.handle_tcp(src_ip, dst_ip, body),
            IPPROTO_ICMP => self.handle_icmp(src_ip, dst_ip, body),
            _ => {}
        }
    }

    fn handle_dhcp(&mut self, dhcp: &[u8]) {
        if dhcp.len() < 240 || dhcp[0] != 1 {
            return; // BOOTREQUEST only
        }
        // Check DHCP magic cookie 99.130.83.99
        if dhcp[236..240] != [99, 130, 83, 99] {
            return;
        }
        let xid = &dhcp[4..8];
        let chaddr = &dhcp[28..34];
        let mut msg_type = 0u8;
        let mut i = 240;
        while i < dhcp.len() {
            let opt = dhcp[i];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            if i + 1 >= dhcp.len() {
                break;
            }
            let len = dhcp[i + 1] as usize;
            if i + 2 + len > dhcp.len() {
                break;
            }
            if opt == 53 && len >= 1 {
                msg_type = dhcp[i + 2];
            }
            i += 2 + len;
        }
        let reply_type = match msg_type {
            1 => 2u8, // DISCOVER -> OFFER
            3 => 5u8, // REQUEST -> ACK
            _ => return,
        };

        let flags = [dhcp[10], dhcp[11]];
        let broadcast = (dhcp[10] & 0x80) != 0;
        let ciaddr_zero = dhcp[12..16] == [0, 0, 0, 0];

        let mut resp = vec![0u8; 240];
        resp[0] = 2; // BOOTREPLY
        resp[1] = 1; // Ethernet
        resp[2] = 6; // HLEN
        resp[4..8].copy_from_slice(xid);
        resp[10..12].copy_from_slice(&flags);
        resp[16..20].copy_from_slice(&GUEST_IP); // yiaddr
        resp[20..24].copy_from_slice(&GW_IP); // siaddr
        resp[28..34].copy_from_slice(chaddr);
        resp[236..240].copy_from_slice(&[99, 130, 83, 99]);

        // Options: msg type, server ID, lease time (86400s), subnet mask, router, DNS, end
        resp.extend_from_slice(&[53, 1, reply_type]);
        resp.extend_from_slice(&[54, 4]);
        resp.extend_from_slice(&GW_IP);
        resp.extend_from_slice(&[51, 4]);
        resp.extend_from_slice(&86400u32.to_be_bytes());
        resp.extend_from_slice(&[1, 4]);
        resp.extend_from_slice(&SUBNET_MASK);
        resp.extend_from_slice(&[3, 4]);
        resp.extend_from_slice(&GW_IP);
        resp.extend_from_slice(&[6, 4]);
        resp.extend_from_slice(&GW_IP);
        resp.push(255);
        if resp.len() < 300 {
            resp.resize(300, 0);
        }

        // RFC 2131: when the client sets the BROADCAST flag (or has no IP yet),
        // both OFFER and ACK must be sent to 255.255.255.255 / ff:ff:ff:ff:ff:ff
        // so an AF_INET SOCK_DGRAM bound to 0.0.0.0:68 receives them before IP assignment.
        let use_broadcast = broadcast || ciaddr_zero || reply_type == 2;
        let dst_mac = if use_broadcast { [0xff; 6] } else { self.guest_mac };
        let dst_ip = if use_broadcast { [255, 255, 255, 255] } else { GUEST_IP };
        let frame = build_udp_frame(dst_mac, GW_IP, 67, dst_ip, 68, &resp);
        self.push_rx_control(frame);
    }

    fn allow_loopback_dns(&self) -> bool {
        self.host_loopback && SKIP_LOOPBACK_DNS_REFS.load(Ordering::Relaxed) == 0
    }

    fn reap_tcp_flows(&mut self, now: Instant) {
        let guest_mac = self.guest_mac;
        let mut rsts = Vec::new();
        self.tcp.retain(|&k, f| match f.state {
            TcpState::Closed => false,
            TcpState::Connecting => {
                if now.saturating_duration_since(f.last_active) >= TCP_CONNECT_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        0,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    false
                } else {
                    true
                }
            }
            TcpState::FinSent => now.saturating_duration_since(f.last_active) < TCP_FIN_TIMEOUT,
            // Keep healthy idle Established TCP connections alive (Postgres pools,
            // SSH, WebSockets), but reap half-open (unacked SYN+ACK), stalled
            // unacked-data, and half-closed guest-FIN flows so dead containers
            // never leak TCP table slots or spin retransmissions forever.
            TcpState::Established => {
                if f.syn_ack_seq.is_some() && now.saturating_duration_since(f.last_active) >= TCP_CONNECT_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                if !f.unacked.is_empty() && now.saturating_duration_since(f.last_ack_progress) >= TCP_UNACKED_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                if f.guest_fin && now.saturating_duration_since(f.last_active) >= TCP_FIN_TIMEOUT {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                if f.zero_win_since.is_some_and(|t| now.saturating_duration_since(t) >= TCP_ZERO_WIN_TIMEOUT) {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                if f.tcp_dns.as_ref().is_some_and(|d| !d.in_flight && d.tx_buf.is_empty())
                    && f.unacked.is_empty()
                    && now.saturating_duration_since(f.last_active) >= TCP_DNS_IDLE_TIMEOUT
                {
                    rsts.push(build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ));
                    return false;
                }
                true
            }
        });
        for rst in rsts {
            self.push_rx_control(rst);
        }
    }

    fn reap_udp_flows(&mut self, now: Instant) {
        self.udp.retain(|k, f| now.saturating_duration_since(f.last_active) < udp_idle_timeout(k.remote_port));
    }

    /// Evicts the UDP flow closest to its own idle expiry so older port-53 DNS
    /// lookups are recycled before healthy tunnels without starving fresh DNS
    /// queries when non-DNS flows fill the table (#1567).
    fn evict_soonest_expiring_udp_flow(&mut self) -> bool {
        let victim = self
            .udp
            .iter()
            .min_by_key(|(k, f)| f.last_active + udp_idle_timeout(k.remote_port))
            .map(|(&k, _)| k);
        match victim {
            Some(k) => self.udp.remove(&k).is_some(),
            None => false,
        }
    }

    /// Frees at least one UDP descriptor on `EMFILE`/`ENFILE`: reaps expired
    /// flows first, and only evicts the soonest-expiring live flow if reaping
    /// freed nothing (#1567).
    fn free_one_udp_fd(&mut self, now: Instant) -> bool {
        let before = self.udp.len();
        self.reap_udp_flows(now);
        self.udp.len() < before || self.evict_soonest_expiring_udp_flow()
    }

    /// Reaps expired UDP flows and, if still at `max_flows`, evicts the flow
    /// closest to expiry so high-rate DNS recursion does not starve outbound
    /// UDP (#1567).
    fn make_room_for_udp_flow(&mut self, max_flows: usize, now: Instant) -> bool {
        if max_flows == 0 {
            return false;
        }
        if self.udp.len() < max_flows {
            return true;
        }
        self.reap_udp_flows(now);
        while self.udp.len() >= max_flows {
            if !self.evict_soonest_expiring_udp_flow() {
                break;
            }
        }
        self.udp.len() < max_flows
    }

    fn handle_udp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], udp: &[u8]) {
        self.handle_udp_with_cap(src_ip, dst_ip, udp, MAX_UDP_FLOWS);
    }

    fn handle_udp_with_cap(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], udp: &[u8], max_flows: usize) {
        let allow_lb = self.allow_loopback_dns();
        self.handle_udp_with_ip_and_dns(src_ip, dst_ip, udp, max_flows, || read_host_dns_ip(allow_lb), connect_sock_ip);
    }

    #[cfg(test)]
    fn handle_udp_with(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        udp: &[u8],
        max_flows: usize,
        connect_fn: impl FnOnce(RawFd, &libc::sockaddr_in) -> libc::c_int,
    ) {
        let allow_lb = self.allow_loopback_dns();
        self.handle_udp_with_ip_and_dns(src_ip, dst_ip, udp, max_flows, || read_host_dns_ip(allow_lb), |fd, ip, port| match ip {
            IpAddr::V4(v4) => {
                let sa = libc::sockaddr_in {
                    sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: port.to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) },
                    sin_zero: [0; 8],
                };
                connect_fn(fd, &sa)
            }
            IpAddr::V6(_) => -1,
        });
    }

    fn handle_udp_with_ip_and_dns(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        udp: &[u8],
        max_flows: usize,
        dns_fn: impl FnOnce() -> IpAddr,
        connect_fn: impl FnOnce(RawFd, IpAddr, u16) -> libc::c_int,
    ) {
        if udp.len() < 8 {
            return;
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if len < 8 || len > udp.len() {
            return;
        }
        let payload = &udp[8..len];
        if src_port == 68 && dst_port == 67 {
            self.handle_dhcp(payload);
            return;
        }
        // Route gateway port 53 through the daemon's split-horizon macOS DNS
        // pool when configured (non-blocking) so corporate VPNs, /etc/resolver,
        // and DoH/DoT work under HVF and userspace NAT.
        if dst_ip == GW_IP
            && dst_port == 53
            && let Some(pool) = &self.dns_pool
        {
            let _ = pool.submit(DnsJob::Udp {
                src_ip,
                src_port,
                query: payload.to_vec(),
                allow_host_loopback: self.host_loopback,
                skip_loopback_53: SKIP_LOOPBACK_DNS_REFS.load(Ordering::Relaxed) > 0,
                reset_gen: self.reset_gen,
            });
            return;
        }

        let Some(real_dst_ip) = resolve_nat_dst_ip(dst_ip, dst_port, self.host_loopback, self.router_port, dns_fn) else {
            return;
        };

        // Key on guest-visible `dst_ip` (not `real_dst_ip`) so `GW_IP:53` and direct
        // queries to the same upstream IP never collide and mis-spoof `reply_src_ip`.
        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: dst_ip, remote_port: dst_port };
        let now = Instant::now();
        // If host upstream DNS changed (e.g. Wi-Fi/VPN switch), replace any stale
        // flow on this source port whose connected peer no longer matches `real_dst_ip`.
        if self.udp.get(&key).is_some_and(|f| f.expected_peer_ip != real_dst_ip) {
            self.udp.remove(&key);
        }
        let fd = if let Some(flow) = self.udp.get_mut(&key) {
            flow.last_active = now;
            flow.fd.as_raw_fd()
        } else {
            if max_flows == 0 {
                return;
            }
            let domain = match real_dst_ip {
                IpAddr::V4(_) => libc::AF_INET,
                IpAddr::V6(_) => libc::AF_INET6,
            };
            // Open and connect the new socket before evicting an existing flow so
            // an unreachable peer or offline host never closes a live flow for
            // nothing. On EMFILE/ENFILE, free an idle/soonest-expiring slot once.
            let sock = match make_nonblock_sock(domain, libc::SOCK_DGRAM, 0) {
                Ok(s) => s,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    if !self.free_one_udp_fd(now) {
                        return;
                    }
                    let Ok(s) = make_nonblock_sock(domain, libc::SOCK_DGRAM, 0) else { return };
                    s
                }
                Err(_) => return,
            };
            // Connect the UDP socket to its single real peer so the kernel filters
            // out datagrams from unrelated senders before they reach recvfrom.
            let rc = connect_fn(sock.as_raw_fd(), real_dst_ip, dst_port);
            if rc != 0 {
                return;
            }
            if !self.make_room_for_udp_flow(max_flows, now) {
                return;
            }
            let raw = sock.as_raw_fd();
            self.udp.insert(
                key,
                UdpFlow {
                    fd: sock,
                    reply_src_ip: dst_ip,
                    reply_src_port: dst_port,
                    expected_peer_ip: real_dst_ip,
                    expected_peer_port: dst_port,
                    last_active: now,
                },
            );
            raw
        };

        // SAFETY: valid connected UDP socket and payload buffer.
        unsafe {
            let _ = libc::send(fd, payload.as_ptr().cast(), payload.len(), 0);
        }
    }

    fn handle_icmp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], icmp: &[u8]) {
        if icmp.len() < 8 {
            return;
        }
        // ICMP Destination Unreachable / Fragmentation Needed (Type 3, Code 4):
        // validate the embedded TCP sequence number (RFC 5927 §7.1) and clamp
        // the matching TCP flow's MSS to the reported next-hop MTU (floor 536,
        // matching RFC 791/879 minimum IPv4 path MTU 576).
        if icmp[0] == 3 && icmp[1] == 4 {
            let next_hop_mtu = u16::from_be_bytes([icmp[6], icmp[7]]) as usize;
            let emb = &icmp[8..];
            if next_hop_mtu >= 576 && emb.len() >= 20 && (emb[0] >> 4) == 4 {
                let ihl = ((emb[0] & 0x0f) as usize) * 4;
                if ihl >= 20 && emb.len() >= ihl + 8 && emb[9] == IPPROTO_TCP {
                    let remote_ip: [u8; 4] = emb[12..16].try_into().unwrap();
                    let guest_ip: [u8; 4] = emb[16..20].try_into().unwrap();
                    let remote_port = u16::from_be_bytes([emb[ihl], emb[ihl + 1]]);
                    let guest_port = u16::from_be_bytes([emb[ihl + 2], emb[ihl + 3]]);
                    let emb_seq = u32::from_be_bytes([emb[ihl + 4], emb[ihl + 5], emb[ihl + 6], emb[ihl + 7]]);
                    let key = FlowKey { guest_ip, guest_port, remote_ip, remote_port };
                    if let Some(flow) = self.tcp.get_mut(&key) {
                        let in_flight = flow.host_seq.wrapping_sub(flow.host_ack_from_guest);
                        let rel = emb_seq.wrapping_sub(flow.host_ack_from_guest);
                        if rel <= in_flight {
                            flow.mss = flow.mss.min((next_hop_mtu - 40).max(536));
                        }
                    }
                }
            }
            return;
        }
        if icmp[0] != 8 || icmp[1] != 0 {
            return; // Echo Request only
        }
        if dst_ip == GW_IP {
            // Drop oversized reassembled echo requests to GW_IP instead of
            // emitting an unfragmented >1500-byte Ethernet frame.
            if icmp.len() > 1480 {
                return;
            }
            let mut reply = icmp.to_vec();
            reply[0] = 0; // Echo Reply
            reply[2] = 0;
            reply[3] = 0;
            let csum = ip_checksum(&reply);
            reply[2..4].copy_from_slice(&csum.to_be_bytes());
            let frame = build_eth_ipv4(self.guest_mac, GW_IP, src_ip, IPPROTO_ICMP, &reply);
            self.push_rx(frame);
            return;
        }
        let dst_addr = Ipv4Addr::from(dst_ip);
        if dst_addr.is_loopback() || dst_addr.is_unspecified() {
            return;
        }
        // Unprivileged macOS ICMP datagram socket!
        let Ok(sock) = make_nonblock_sock(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) else { return };
        let guest_id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let sa = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(dst_ip) },
            sin_zero: [0; 8],
        };
        let sent = unsafe {
            libc::sendto(
                sock.as_raw_fd(),
                icmp.as_ptr().cast(),
                icmp.len(),
                0,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if sent > 0 && self.icmp.len() < 64 {
            self.icmp.push(IcmpFlow {
                fd: sock,
                guest_ip: src_ip,
                remote_ip: dst_ip,
                guest_id,
                last_active: Instant::now(),
            });
        }
    }

    fn handle_tcp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], tcp: &[u8]) {
        if tcp.len() < 20 {
            return;
        }
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap());
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        if data_off < 20 || data_off > tcp.len() {
            return;
        }
        let flags = tcp[13];
        let win = u16::from_be_bytes([tcp[14], tcp[15]]);
        let payload = &tcp[data_off..];
        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: dst_ip, remote_port: dst_port };

        if flags & TCP_RST != 0 {
            self.tcp.remove(&key);
            return;
        }

        if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
            self.handle_tcp_syn(src_ip, src_port, dst_ip, dst_port, seq, win, tcp, data_off, MAX_TCP_FLOWS);
            return;
        }

        let Some(flow) = self.tcp.get_mut(&key) else {
            if flags & TCP_ACK != 0 {
                self.push_rx_control(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, ack, 0, TCP_RST, 0, false, &[],
                ));
            }
            return;
        };
        let now = Instant::now();
        flow.last_active = now;

        let mut fast_retx_frame: Option<Vec<u8>> = None;
        if flags & TCP_ACK != 0 {
            let prev_guest_win = flow.guest_win;
            flow.guest_win = (win as usize) << flow.guest_wscale;
            if flow.guest_win == 0 {
                flow.zero_win_since.get_or_insert(now);
            } else {
                flow.zero_win_since = None;
            }
            let acked = ack.wrapping_sub(flow.host_ack_from_guest) as i32;
            // RFC 1122 4.2.2.17: a valid zero-window ACK shows the guest is
            // still alive under receive-buffer pressure; keep the unacked
            // stall timer from killing the connection while it persists.
            if acked == 0 && flow.guest_win == 0 {
                flow.last_ack_progress = now;
            }
            if acked > 0 {
                flow.last_ack_progress = now;
                flow.retransmit_at = now;
                flow.dup_acks = 0;
                let mut rem = acked as usize;
                // Consume our SYN+ACK sequence number if guest ACKed it.
                if let Some(syn_seq) = flow.syn_ack_seq
                    && rem > 0
                    && flow.host_ack_from_guest == syn_seq
                {
                    flow.host_ack_from_guest = flow.host_ack_from_guest.wrapping_add(1);
                    flow.syn_ack_seq = None;
                    rem -= 1;
                }
                let drain = rem.min(flow.unacked.len());
                flow.unacked.drain(..drain);
                rem -= drain;
                flow.host_ack_from_guest = flow.host_ack_from_guest.wrapping_add(drain as u32);
                // Consume FIN sequence number if guest ACKed our FIN.
                if let Some(fin_seq) = flow.host_fin_seq
                    && rem > 0
                    && flow.host_ack_from_guest == fin_seq
                {
                    flow.host_ack_from_guest = flow.host_ack_from_guest.wrapping_add(1);
                    flow.host_fin_acked = true;
                    if flow.guest_fin && flow.to_host.is_empty() {
                        flow.state = TcpState::Closed;
                    }
                }
            } else if acked == 0
                && flow.guest_win == prev_guest_win
                && payload.is_empty()
                && flags & TCP_FIN == 0
                && flow.syn_ack_seq.is_none()
                && !flow.unacked.is_empty()
                && flow.guest_win > 0
            {
                flow.dup_acks = flow.dup_acks.saturating_add(1);
                if flow.dup_acks == 3 {
                    let mss = flow.mss.max(64);
                    let mut chunk = Vec::with_capacity(mss.min(flow.unacked.len()));
                    for &b in flow.unacked.iter().take(mss) {
                        chunk.push(b);
                    }
                    let rx_win = tcp_recv_win(flow);
                    flow.last_rx_win = rx_win;
                    flow.retransmit_at = now;
                    flow.last_tx = now;
                    fast_retx_frame = Some(build_tcp_frame(
                        self.guest_mac,
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        flow.host_ack_from_guest,
                        flow.guest_rcv_nxt,
                        TCP_ACK | TCP_PSH,
                        rx_win,
                        false,
                        &chunk,
                    ));
                }
            }
        }

        let mut need_ack = false;
        let mut accepted_all = true;
        let mut host_reset = false;
        if !payload.is_empty() {
            if seq == flow.guest_rcv_nxt {
                if flow.host_write_closed {
                    // Peer already closed its read half; while Established, ACK
                    // and discard further upload bytes so the poll worker can
                    // finish draining the peer's response before FIN.
                    if flow.state == TcpState::Established && flow.syn_ack_seq.is_none() {
                        flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(payload.len() as u32);
                        need_ack = true;
                    } else {
                        host_reset = true;
                    }
                } else {
                    let room = MAX_TCP_TO_HOST.saturating_sub(flow.to_host.len());
                    let take = payload.len().min(room);
                    if take > 0 {
                        flow.to_host.extend(&payload[..take]);
                        flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(take as u32);
                        if drain_tcp_to_host(flow) {
                            flow.host_write_closed = true;
                            flow.to_host.clear();
                            if flow.state != TcpState::Established || flow.syn_ack_seq.is_some() {
                                host_reset = true;
                            }
                        }
                    }
                    accepted_all = take == payload.len();
                    need_ack = true;
                }
            } else {
                // Out-of-order or retransmit: ACK our current expected seq.
                accepted_all = false;
                need_ack = true;
            }
        } else if seq != flow.guest_rcv_nxt {
            // Zero-window or keep-alive probe (empty segment with old seq): reply
            // with a pure ACK carrying our live receive window.
            need_ack = true;
        }

        if host_reset {
            let rst = build_tcp_frame(
                self.guest_mac,
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                flow.host_seq,
                flow.guest_rcv_nxt,
                TCP_RST | TCP_ACK,
                0,
                false,
                &[],
            );
            self.tcp.remove(&key);
            self.push_rx_control(rst);
            return;
        }

        if flags & TCP_FIN != 0 && accepted_all && seq.wrapping_add(payload.len() as u32) == flow.guest_rcv_nxt {
            flow.guest_fin = true;
            flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(1);
            need_ack = true;
            if flow.to_host.is_empty() {
                if let Some(fd) = flow.fd.as_ref() {
                    unsafe {
                        let _ = libc::shutdown(fd.as_raw_fd(), libc::SHUT_WR);
                    }
                }
                if flow.host_fin_acked {
                    flow.state = TcpState::Closed;
                }
            }
        }

        let is_tcp_dns = flow.tcp_dns.is_some();
        let closed = flow.state == TcpState::Closed;
        let ack_frame = if need_ack {
            let rx_win = tcp_recv_win(flow);
            flow.last_rx_win = rx_win;
            Some(build_tcp_frame(
                self.guest_mac,
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                flow.host_seq,
                flow.guest_rcv_nxt,
                TCP_ACK,
                rx_win,
                false,
                &[],
            ))
        } else {
            None
        };
        if let Some(f) = fast_retx_frame {
            self.push_rx(f);
        }
        if let Some(f) = ack_frame {
            self.push_rx_control(f);
        }

        if closed {
            self.tcp.remove(&key);
        } else if is_tcp_dns {
            self.pump_tcp_dns(key);
        }
    }

    /// Drives non-blocking TCP DNS framing for a `GW_IP:53` flow: drains
    /// outbound reply bytes to the guest, extracts complete 2-byte length-prefixed
    /// queries to `DnsPool`, and sends `FIN` once done. Never blocks DNS workers
    /// on idle or partial guest TCP connections.
    fn pump_tcp_dns(&mut self, key: FlowKey) -> bool {
        let mut produced = false;
        let mut out_frames: Vec<(Vec<u8>, bool)> = Vec::new();
        let guest_mac = self.guest_mac;
        let rx_base = self.rx_frames.len();
        let pool = self.dns_pool.clone();
        let allow_host_loopback = self.host_loopback;
        let skip_loopback_53 = SKIP_LOOPBACK_DNS_REFS.load(Ordering::Relaxed) > 0;
        let now = Instant::now();

        if let Some(flow) = self.tcp.get_mut(&key) {
            if flow.syn_ack_seq.is_some() {
                return false;
            }
            // 1. Drain buffered DNS replies to the guest within guest_win / inflight caps.
            if flow.state == TcpState::Established {
                loop {
                    let avail_win = flow.guest_win.saturating_sub(flow.unacked.len());
                    let max_in_flight = TCP_MAX_INFLIGHT.saturating_sub(flow.unacked.len());
                    let budget = avail_win.min(max_in_flight);
                    let has_tx = flow.tcp_dns.as_ref().is_some_and(|d| !d.tx_buf.is_empty());
                    if !has_tx || budget == 0 || rx_base + out_frames.len() >= RX_DATA_CAP {
                        break;
                    }
                    let take = {
                        let dns = flow.tcp_dns.as_mut().unwrap();
                        let n = budget.min(flow.mss.max(64)).min(dns.tx_buf.len());
                        dns.tx_buf.drain(..n).collect::<Vec<u8>>()
                    };
                    let seq = flow.host_seq;
                    flow.host_seq = flow.host_seq.wrapping_add(take.len() as u32);
                    if flow.unacked.is_empty() {
                        flow.last_ack_progress = now;
                        flow.retransmit_at = now;
                    }
                    flow.unacked.extend(&take);
                    flow.last_tx = now;
                    flow.last_active = now;
                    let rx_win = tcp_recv_win(flow);
                    flow.last_rx_win = rx_win;
                    out_frames.push((
                        build_tcp_frame(
                            guest_mac,
                            key.remote_ip,
                            key.remote_port,
                            key.guest_ip,
                            key.guest_port,
                            seq,
                            flow.guest_rcv_nxt,
                            TCP_ACK | TCP_PSH,
                            rx_win,
                            false,
                            &take,
                        ),
                        false,
                    ));
                    produced = true;
                }
            }

            // 2. Pull any queued upload bytes into `dns.rx_buf` and submit at most one
            //    complete DNS query at a time per flow.
            let prev_win_bytes = (flow.last_rx_win as usize) << flow.host_wscale;
            let _ = drain_tcp_to_host(flow);
            let new_win = tcp_recv_win(flow);
            let new_win_bytes = (new_win as usize) << flow.host_wscale;
            if new_win_bytes.saturating_sub(prev_win_bytes) >= TCP_MSS {
                flow.last_rx_win = new_win;
                out_frames.push((
                    build_tcp_frame(
                        guest_mac,
                        key.remote_ip,
                        key.remote_port,
                        key.guest_ip,
                        key.guest_port,
                        flow.host_seq,
                        flow.guest_rcv_nxt,
                        TCP_ACK,
                        new_win,
                        false,
                        &[],
                    ),
                    true,
                ));
                produced = true;
            }

            if flow.state == TcpState::Established
                && let Some(dns) = flow.tcp_dns.as_mut()
            {
                if !dns.in_flight && !dns.closing {
                    if dns.queries_served >= 16 {
                        dns.closing = true;
                    } else if dns.rx_buf.len() >= 2 {
                        let qlen = usize::from(u16::from_be_bytes([dns.rx_buf[0], dns.rx_buf[1]]));
                        if !(12..=4096).contains(&qlen) {
                            dns.closing = true;
                        } else if dns.rx_buf.len() >= 2 + qlen {
                            let query = dns.rx_buf[2..2 + qlen].to_vec();
                            dns.rx_buf.drain(..2 + qlen);
                            dns.queries_served = dns.queries_served.saturating_add(1);
                            if pool.as_ref().is_some_and(|p| {
                                p.submit(DnsJob::TcpQuery {
                                    key,
                                    flow_id: flow.id,
                                    query,
                                    allow_host_loopback,
                                    skip_loopback_53,
                                })
                            }) {
                                dns.in_flight = true;
                            } else {
                                dns.closing = true;
                            }
                        }
                    }
                }
                let done_serving = !dns.in_flight
                    && dns.tx_buf.is_empty()
                    && (dns.closing
                        || dns.queries_served >= 16
                        || (flow.guest_fin && flow.to_host.is_empty() && dns.rx_buf.is_empty()));
                if done_serving && flow.host_fin_seq.is_none() {
                    let seq = flow.host_seq;
                    flow.host_fin_seq = Some(seq);
                    flow.host_seq = flow.host_seq.wrapping_add(1);
                    flow.state = TcpState::FinSent;
                    flow.last_tx = now;
                    let rx_win = tcp_recv_win(flow);
                    flow.last_rx_win = rx_win;
                    out_frames.push((
                        build_tcp_frame(
                            guest_mac,
                            key.remote_ip,
                            key.remote_port,
                            key.guest_ip,
                            key.guest_port,
                            seq,
                            flow.guest_rcv_nxt,
                            TCP_FIN | TCP_ACK,
                            rx_win,
                            false,
                            &[],
                        ),
                        true,
                    ));
                    produced = true;
                }
            }
        }

        for (frame, is_ctrl) in out_frames {
            if is_ctrl {
                self.push_rx_control(frame);
            } else {
                self.push_rx(frame);
            }
        }
        produced
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_tcp_syn(
        &mut self,
        src_ip: [u8; 4],
        src_port: u16,
        dst_ip: [u8; 4],
        dst_port: u16,
        seq: u32,
        win: u16,
        tcp: &[u8],
        data_off: usize,
        max_flows: usize,
    ) {
        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: dst_ip, remote_port: dst_port };
        let now = Instant::now();
        // Deduplicate retransmitted SYN while connecting or waiting for SYN+ACK
        // acknowledgment so slow VPN/WAN handshakes are never restarted. Do not
        // refresh `last_active` on duplicate SYN so blackholed peers still expire
        // cleanly at `TCP_CONNECT_TIMEOUT`.
        if let Some(existing) = self.tcp.get_mut(&key) {
            if existing.state == TcpState::Connecting && seq.wrapping_add(1) == existing.guest_rcv_nxt {
                return;
            }
            if existing.state == TcpState::Established
                && let Some(isn) = existing.syn_ack_seq
                && seq.wrapping_add(1) == existing.guest_rcv_nxt
            {
                existing.last_tx = now;
                let rcv_nxt = existing.guest_rcv_nxt;
                let ws_opt = tcp_syn_wscale_opt(existing);
                // RFC 7323 §2.2: SYN+ACK window is always unscaled.
                existing.last_rx_win = TCP_RECV_WIN;
                self.push_rx_control(build_tcp_frame_opts(
                    self.guest_mac,
                    dst_ip,
                    dst_port,
                    src_ip,
                    src_port,
                    isn,
                    rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    TCP_RECV_WIN,
                    true,
                    ws_opt,
                    &[],
                ));
                return;
            }
        }

        let mut guest_wscale_opt: Option<u8> = None;
        let mut guest_mss_opt: Option<usize> = None;
        let mut oi = 20;
        while oi < data_off {
            let kind = tcp[oi];
            if kind == 0 {
                break;
            }
            if kind == 1 {
                oi += 1;
                continue;
            }
            if oi + 1 >= data_off {
                break;
            }
            let olen = tcp[oi + 1] as usize;
            if olen < 2 || oi + olen > data_off {
                break;
            }
            if kind == 2 && olen == 4 {
                guest_mss_opt = Some(u16::from_be_bytes([tcp[oi + 2], tcp[oi + 3]]) as usize);
            } else if kind == 3 && olen == 3 {
                guest_wscale_opt = Some(tcp[oi + 2].min(14));
            }
            oi += olen;
        }
        let guest_mss = guest_mss_opt.map_or(536, |m| m.clamp(64, TCP_MSS));
        let guest_wscale = guest_wscale_opt.unwrap_or(0);
        let host_wscale = if guest_wscale_opt.is_some() { TCP_OUR_WSCALE } else { 0 };

        if !self.tcp.contains_key(&key) && self.tcp.len() >= max_flows {
            self.reap_tcp_flows(now);
        }
        if !self.tcp.contains_key(&key) && self.tcp.len() >= max_flows {
            self.push_rx_control(build_tcp_frame(
                self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
            ));
            return;
        }

        // Handle TCP DNS to `GW_IP:53` non-blockingly in `NetState` so idle or
        // slow TCP connections never hold a DNS worker thread; complete queries
        // are dispatched individually to `DnsPool`.
        let (sock, tcp_dns, connected_now) = if dst_ip == GW_IP && dst_port == 53 && self.dns_pool.is_some() {
            (None, Some(TcpDnsState::default()), true)
        } else {
            let allow_lb = self.allow_loopback_dns();
            let Some(target_ip) = resolve_nat_dst_ip(dst_ip, dst_port, self.host_loopback, self.router_port, || read_host_dns_ip(allow_lb)) else {
                self.push_rx_control(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                ));
                return;
            };

            let domain = match target_ip {
                IpAddr::V4(_) => libc::AF_INET,
                IpAddr::V6(_) => libc::AF_INET6,
            };
            let sock = match make_nonblock_sock(domain, libc::SOCK_STREAM, 0) {
                Ok(s) => s,
                Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    let _ = self.free_one_udp_fd(now);
                    match make_nonblock_sock(domain, libc::SOCK_STREAM, 0) {
                        Ok(s) => s,
                        Err(_) => {
                            self.push_rx_control(build_tcp_frame(
                                self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                            ));
                            return;
                        }
                    }
                }
                Err(_) => {
                    self.push_rx_control(build_tcp_frame(
                        self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                    ));
                    return;
                }
            };
            unsafe {
                let one: libc::c_int = 1;
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_KEEPALIVE,
                    (&one as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            let rc = connect_sock_ip(sock.as_raw_fd(), target_ip, dst_port);
            let connected_now = rc == 0;
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINPROGRESS) {
                    self.push_rx_control(build_tcp_frame(
                        self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                    ));
                    return;
                }
            }
            (Some(sock), None, connected_now)
        };

        let isn = self.next_isn();
        let mut flow = TcpFlow {
            id: next_tcp_flow_id(),
            fd: sock,
            tcp_dns,
            state: if connected_now { TcpState::Established } else { TcpState::Connecting },
            host_seq: if connected_now { isn.wrapping_add(1) } else { isn },
            host_ack_from_guest: isn,
            guest_rcv_nxt: seq.wrapping_add(1),
            // RFC 7323 §2.2: SYN window is always unscaled.
            guest_win: (win as usize).max(guest_mss),
            mss: guest_mss,
            guest_wscale,
            host_wscale,
            to_host: VecDeque::new(),
            unacked: VecDeque::new(),
            syn_ack_seq: connected_now.then_some(isn),
            guest_fin: false,
            host_fin_seq: None,
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: TCP_RECV_WIN,
            last_tx: now,
            retransmit_at: now,
            dup_acks: 0,
            last_ack_progress: now,
            zero_win_since: None,
            last_persist_probe: now,
            last_active: now,
        };
        if connected_now {
            let ws_opt = tcp_syn_wscale_opt(&flow);
            let f = build_tcp_frame_opts(
                self.guest_mac,
                dst_ip,
                dst_port,
                src_ip,
                src_port,
                isn,
                flow.guest_rcv_nxt,
                TCP_SYN | TCP_ACK,
                TCP_RECV_WIN,
                true,
                ws_opt,
                &[],
            );
            flow.last_tx = now;
            self.push_rx_control(f);
        }
        self.tcp.insert(key, flow);
    }
}

fn drain_tcp_to_host(flow: &mut TcpFlow) -> bool {
    if let Some(dns) = flow.tcp_dns.as_mut() {
        let room = MAX_TCP_DNS_RX.saturating_sub(dns.rx_buf.len());
        let take = room.min(flow.to_host.len());
        if take > 0 {
            dns.rx_buf.extend(flow.to_host.drain(..take));
        }
        return false;
    }
    let Some(fd) = flow.fd.as_ref().map(AsRawFd::as_raw_fd) else {
        return false;
    };
    while !flow.to_host.is_empty() {
        let (front, _) = flow.to_host.as_slices();
        if front.is_empty() {
            flow.to_host.make_contiguous();
            continue;
        }
        let n = unsafe { libc::write(fd, front.as_ptr().cast(), front.len()) };
        if n > 0 {
            flow.to_host.drain(..(n as usize));
        } else if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => break,
                io::ErrorKind::Interrupted => continue,
                _ => return true,
            }
        } else {
            return true;
        }
    }
    if flow.to_host.is_empty() && flow.guest_fin {
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_WR);
        }
        if flow.host_fin_acked {
            flow.state = TcpState::Closed;
        }
    }
    false
}

fn retransmit_tcp_frames(g: &mut NetState, now: Instant) {
    let guest_mac = g.guest_mac;
    let mut retx_ctrl = Vec::new();
    let mut retx_data = Vec::new();
    for (&k, f) in &mut g.tcp {
        // RFC 1122 §4.2.2.17 zero-window persist probe: if the guest advertised
        // a 0 receive window and its window-update ACK was dropped while
        // `unacked` is empty, probe with `seq = host_seq - 1` so Linux replies
        // immediately with its current `rcv_wnd`.
        if f.state == TcpState::Established
            && f.syn_ack_seq.is_none()
            && f.unacked.is_empty()
            && f.guest_win == 0
            && now.saturating_duration_since(f.last_persist_probe) >= TCP_PERSIST_INTERVAL
        {
            let rx_win = tcp_recv_win(f);
            f.last_rx_win = rx_win;
            retx_ctrl.push(build_tcp_frame(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                f.host_seq.wrapping_sub(1),
                f.guest_rcv_nxt,
                TCP_ACK,
                rx_win,
                false,
                &[],
            ));
            f.last_persist_probe = now;
            continue;
        }
        if now.saturating_duration_since(f.retransmit_at) < TCP_RETX_INTERVAL {
            continue;
        }
        if let Some(isn) = f.syn_ack_seq {
            let ws_opt = tcp_syn_wscale_opt(f);
            f.last_rx_win = TCP_RECV_WIN;
            retx_ctrl.push(build_tcp_frame_opts(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                isn,
                f.guest_rcv_nxt,
                TCP_SYN | TCP_ACK,
                TCP_RECV_WIN,
                true,
                ws_opt,
                &[],
            ));
            f.last_tx = now;
            f.retransmit_at = now;
        } else if !f.unacked.is_empty() {
            let mss = f.mss.max(64);
            let rx_win = tcp_recv_win(f);
            f.last_rx_win = rx_win;
            let mut offset = 0usize;
            for _ in 0..2 {
                if offset >= f.unacked.len() || g.rx_frames.len() + retx_data.len() >= RX_DATA_CAP {
                    break;
                }
                let take = mss.min(f.unacked.len() - offset);
                let mut chunk = Vec::with_capacity(take);
                for &b in f.unacked.iter().skip(offset).take(take) {
                    chunk.push(b);
                }
                retx_data.push(build_tcp_frame(
                    guest_mac,
                    k.remote_ip,
                    k.remote_port,
                    k.guest_ip,
                    k.guest_port,
                    f.host_ack_from_guest.wrapping_add(offset as u32),
                    f.guest_rcv_nxt,
                    TCP_ACK | TCP_PSH,
                    rx_win,
                    false,
                    &chunk,
                ));
                offset += take;
            }
            if offset > 0 {
                f.last_tx = now;
                f.retransmit_at = now;
            }
        } else if let Some(fin_seq) = f.host_fin_seq
            && !f.host_fin_acked
        {
            let rx_win = tcp_recv_win(f);
            f.last_rx_win = rx_win;
            retx_ctrl.push(build_tcp_frame(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                fin_seq,
                f.guest_rcv_nxt,
                TCP_FIN | TCP_ACK,
                rx_win,
                false,
                &[],
            ));
            f.last_tx = now;
            f.retransmit_at = now;
        }
    }
    for frame in retx_ctrl {
        g.push_rx_control(frame);
    }
    for frame in retx_data {
        g.push_rx(frame);
    }
}

/// Computes the optimal `poll()` timeout so an idle VM burns zero CPU wakeups
/// while active retransmissions, zero-window persist probes, and UDP/ICMP/frag
/// timers stay responsive.
fn next_poll_timeout_ms(g: &NetState) -> libc::c_int {
    if !g.rx_frames.is_empty() {
        return 50;
    }
    let needs_fast_retx = g.tcp.values().any(|f| {
        f.syn_ack_seq.is_some()
            || !f.unacked.is_empty()
            || (f.host_fin_seq.is_some() && !f.host_fin_acked)
            || (f.state == TcpState::Established && f.syn_ack_seq.is_none() && f.guest_win == 0)
    });
    if needs_fast_retx {
        return 50;
    }
    let has_expiring_flows = !g.udp.is_empty()
        || !g.icmp.is_empty()
        || !g.frags.entries.is_empty()
        || g.tcp.values().any(|f| {
            matches!(f.state, TcpState::Connecting | TcpState::FinSent) || f.guest_fin || f.tcp_dns.is_some()
        });
    if has_expiring_flows {
        return 1000;
    }
    -1
}

pub struct NetHost {
    state: Arc<Mutex<NetState>>,
    wake_w: OwnedFd,
    stop: Arc<AtomicBool>,
}

impl NetHost {
    pub fn new(guest_mac: [u8; 6], host_loopback: bool, router_port: Option<fn(u16) -> bool>) -> io::Result<(Arc<Self>, OwnedFd)> {
        Self::new_with_dns(guest_mac, host_loopback, router_port, None)
    }

    pub fn new_with_dns(
        guest_mac: [u8; 6],
        host_loopback: bool,
        router_port: Option<fn(u16) -> bool>,
        dns_resolver: Option<DnsResolver>,
    ) -> io::Result<(Arc<Self>, OwnedFd)> {
        Self::new_with_dns_qos(guest_mac, host_loopback, router_port, dns_resolver, false)
    }

    pub fn new_with_dns_qos(
        guest_mac: [u8; 6],
        host_loopback: bool,
        router_port: Option<fn(u16) -> bool>,
        dns_resolver: Option<DnsResolver>,
        fast_cores: bool,
    ) -> io::Result<(Arc<Self>, OwnedFd)> {
        let (wake_r, wake_w) = make_wake_pipe()?;
        let host = Arc::new(Self {
            state: Arc::new(Mutex::new(NetState {
                guest_mac,
                host_loopback,
                router_port,
                dns_pool: None,
                frags: FragTable::default(),
                rx_frames: VecDeque::new(),
                tcp: HashMap::new(),
                udp: HashMap::new(),
                icmp: Vec::new(),
                isn_counter: 0x1000_0000,
                reset_gen: 0,
            })),
            wake_w,
            stop: Arc::new(AtomicBool::new(false)),
        });
        if let Some(resolver) = dns_resolver {
            let pool = Arc::new(DnsPool::spawn(resolver, Arc::downgrade(&host), fast_cores)?);
            host.state().dns_pool = Some(pool);
        }
        Ok((host, wake_r))
    }

    pub fn wake(&self) {
        let b = [1u8; 1];
        unsafe {
            let _ = libc::write(self.wake_w.as_raw_fd(), b.as_ptr().cast(), 1);
        }
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(pool) = self.state().dns_pool.take() {
            pool.shutdown();
        }
        self.wake();
    }

    fn state(&self) -> std::sync::MutexGuard<'_, NetState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The next frame for the guest, if any.
    pub fn pop_rx(&self) -> Option<Vec<u8>> {
        self.state().rx_frames.pop_front()
    }

    /// Puts back a frame the guest could not take yet, first in line.
    pub fn unpop_rx(&self, frame: Vec<u8>) {
        self.state().rx_frames.push_front(frame);
    }

    /// Whether frames are waiting for the guest.
    pub fn has_rx(&self) -> bool {
        !self.state().rx_frames.is_empty()
    }

    /// An Ethernet frame the guest sent.
    pub fn from_guest(&self, frame: &[u8]) {
        self.state().handle_tx_frame(frame);
    }

    /// Clears active NAT sessions, reassembly fragments, and queued RX frames
    /// when the guest resets the virtio-net device.
    pub fn reset(&self) {
        let mut g = self.state();
        g.reset_gen = g.reset_gen.wrapping_add(1);
        g.tcp.clear();
        g.udp.clear();
        g.icmp.clear();
        g.frags = FragTable::default();
        g.rx_frames.clear();
        drop(g);
        self.wake();
    }
}

impl Drop for NetHost {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl std::fmt::Debug for NetHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetHost").finish_non_exhaustive()
    }
}

/// How the worker hands frames to the guest and takes frames from it.
pub trait GuestLink: Send + 'static {
    /// Hands the guest the frames waiting in `host`, as many as it takes now.
    fn deliver(&mut self, host: &NetHost);

    /// A descriptor the worker polls for this link, with the events wanted.
    fn poll_fd(&self) -> Option<(RawFd, i16)> {
        None
    }

    /// The descriptor from [`GuestLink::poll_fd`] reported `revents`.
    fn ready(&mut self, _host: &NetHost, _revents: i16) {}
}

/// The Virtualization.framework end of the stack: a connected datagram
/// socket, one Ethernet frame per datagram, whose peer is the VM's
/// `VZFileHandleNetworkDeviceAttachment`.
pub struct SocketLink {
    fd: OwnedFd,
    buf: Vec<u8>,
    /// The socket was full: wait for `POLLOUT` before sending again.
    blocked: bool,
}

/// Socket buffers as other Virtualization.framework hosts size them (vfkit):
/// the receive side at least four times the send side, as Apple asks.
const LINK_SNDBUF: libc::c_int = 1 << 20;
const LINK_RCVBUF: libc::c_int = 4 << 20;

impl SocketLink {
    /// The link, and the descriptor to hand the VM's network attachment.
    pub fn pair() -> io::Result<(SocketLink, OwnedFd)> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` has room for the two descriptors socketpair writes.
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socketpair succeeded, so both are fresh descriptors we own.
        let (ours, vm) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        for fd in [&ours, &vm] {
            set_cloexec(fd.as_raw_fd());
            for (opt, size) in [(libc::SO_SNDBUF, LINK_SNDBUF), (libc::SO_RCVBUF, LINK_RCVBUF)] {
                // SAFETY: a valid socket and an int-sized option value.
                let rc = unsafe {
                    libc::setsockopt(
                        fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        opt,
                        (&size as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        // SAFETY: fcntl on a descriptor we own.
        unsafe {
            let flags = libc::fcntl(ours.as_raw_fd(), libc::F_GETFL);
            if flags < 0 || libc::fcntl(ours.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((SocketLink { fd: ours, buf: vec![0u8; 65536], blocked: false }, vm))
    }
}

impl std::fmt::Debug for SocketLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketLink").field("fd", &self.fd).field("blocked", &self.blocked).finish_non_exhaustive()
    }
}

impl GuestLink for SocketLink {
    fn deliver(&mut self, host: &NetHost) {
        while let Some(frame) = host.pop_rx() {
            // SAFETY: a valid socket and a buffer of `frame.len()` bytes.
            let n = unsafe { libc::send(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if matches!(e.raw_os_error(), Some(libc::EAGAIN | libc::ENOBUFS)) {
                    host.unpop_rx(frame);
                    self.blocked = true;
                    return;
                }
                // Anything else (the VM is gone, a frame too large): drop
                // the frame, as a network card would.
            }
        }
        self.blocked = false;
    }

    fn poll_fd(&self) -> Option<(RawFd, i16)> {
        Some((self.fd.as_raw_fd(), libc::POLLIN | if self.blocked { libc::POLLOUT } else { 0 }))
    }

    fn ready(&mut self, host: &NetHost, revents: i16) {
        if revents & libc::POLLIN != 0 {
            // A bounded batch, so a busy guest can't starve the host side.
            for _ in 0..256 {
                // SAFETY: a valid socket and a buffer of `buf.len()` bytes.
                let n = unsafe { libc::recv(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len(), 0) };
                if n <= 0 {
                    break;
                }
                host.from_guest(&self.buf[..n as usize]);
            }
        }
        if revents & (libc::POLLIN | libc::POLLOUT) != 0 {
            self.deliver(host);
        }
    }
}

/// The stack on a [`SocketLink`], with its worker thread; stopped when
/// dropped.
#[derive(Debug)]
pub struct SocketNat {
    host: Arc<NetHost>,
    worker: Option<JoinHandle<()>>,
}

impl SocketNat {
    /// Starts the stack for a guest network card with MAC address `mac`
    /// (`aa:bb:cc:dd:ee:ff`). Returns it and the descriptor for the VM's
    /// `VZFileHandleNetworkDeviceAttachment`.
    pub fn start(mac: &str, host_loopback: bool, router_port: Option<fn(u16) -> bool>) -> io::Result<(SocketNat, OwnedFd)> {
        Self::start_with_dns(mac, host_loopback, router_port, None)
    }

    pub fn start_with_dns(
        mac: &str,
        host_loopback: bool,
        router_port: Option<fn(u16) -> bool>,
        dns_resolver: Option<DnsResolver>,
    ) -> io::Result<(SocketNat, OwnedFd)> {
        let mac = parse_mac(mac)?;
        let (link, vm_end) = SocketLink::pair()?;
        let (host, wake_r) = NetHost::new_with_dns(mac, host_loopback, router_port, dns_resolver)?;
        let worker = spawn_net_worker(Arc::clone(&host), wake_r, link, false)?;
        Ok((SocketNat { host, worker: Some(worker) }, vm_end))
    }
}

impl Drop for SocketNat {
    fn drop(&mut self) {
        self.host.shutdown();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

enum PollTag {
    Tcp(FlowKey, u64),
    Udp(FlowKey),
    Icmp(usize),
}

/// Handles one polled TCP flow event (`POLLIN`/`POLLOUT`/`POLLHUP`/`POLLERR`).
/// Returns `(produced_frames, should_drop_flow)`.
///
/// When `to_host` drain hits `EPIPE`/`ECONNRESET` on `POLLHUP`, clears `to_host`
/// (preventing a `POLLOUT` spin) and still drains any readable response bytes
/// (e.g. HTTP 413/401) and clean EOF (`FIN`) from the peer before falling back
/// to `RST`.
#[cfg(test)]
fn process_tcp_poll_event(
    guest_mac: [u8; 6],
    k: FlowKey,
    f: &mut TcpFlow,
    rev: i16,
    now: Instant,
    pkt_buf: &mut [u8],
    out_frames: &mut Vec<(Vec<u8>, bool)>,
) -> (bool, bool) {
    let mut unlimited = usize::MAX;
    process_tcp_poll_event_budgeted(guest_mac, k, f, rev, now, pkt_buf, out_frames, &mut unlimited)
}

fn process_tcp_poll_event_budgeted(
    guest_mac: [u8; 6],
    k: FlowKey,
    f: &mut TcpFlow,
    rev: i16,
    now: Instant,
    pkt_buf: &mut [u8],
    out_frames: &mut Vec<(Vec<u8>, bool)>,
    rx_budget: &mut usize,
) -> (bool, bool) {
    let Some(fd) = f.fd.as_ref().map(AsRawFd::as_raw_fd) else {
        return (false, false);
    };
    let mut produced = false;

    if f.state == TcpState::Connecting {
        if rev & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) == 0 {
            return (false, false);
        }
        f.last_active = now;
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut so_err as *mut libc::c_int).cast(),
                &mut len,
            );
        }
        if so_err == 0 && rev & libc::POLLERR == 0 {
            let isn = f.host_seq;
            f.host_seq = isn.wrapping_add(1);
            f.host_ack_from_guest = isn;
            f.syn_ack_seq = Some(isn);
            f.state = TcpState::Established;
            f.last_tx = now;
            f.retransmit_at = now;
            f.last_ack_progress = now;
            let ws_opt = tcp_syn_wscale_opt(f);
            out_frames.push((
                build_tcp_frame_opts(
                    guest_mac,
                    k.remote_ip,
                    k.remote_port,
                    k.guest_ip,
                    k.guest_port,
                    isn,
                    f.guest_rcv_nxt,
                    TCP_SYN | TCP_ACK,
                    TCP_RECV_WIN,
                    true,
                    ws_opt,
                    &[],
                ),
                true,
            ));
            return (true, false);
        }
        out_frames.push((
            build_tcp_frame(
                guest_mac,
                k.remote_ip,
                k.remote_port,
                k.guest_ip,
                k.guest_port,
                0,
                f.guest_rcv_nxt,
                TCP_RST | TCP_ACK,
                0,
                false,
                &[],
            ),
            true,
        ));
        return (true, true);
    }

    // Treat POLLHUP | POLLERR as writable when `to_host` is non-empty
    // because macOS can return POLLHUP without POLLOUT on a closed peer.
    if rev & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0 && !f.to_host.is_empty() {
        f.last_active = now;
        let (reset, win_ack) = drain_tcp_and_maybe_ack(guest_mac, k, f);
        if reset {
            f.host_write_closed = true;
            f.to_host.clear();
            if f.state != TcpState::Established || f.syn_ack_seq.is_some() {
                out_frames.push((
                    build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        f.host_seq,
                        f.guest_rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        false,
                        &[],
                    ),
                    true,
                ));
                return (true, true);
            }
        } else if let Some(ack) = win_ack {
            out_frames.push((ack, true));
            *rx_budget = rx_budget.saturating_sub(1);
            produced = true;
        }
    }

    let mut dropped = false;

    if f.state == TcpState::Established && f.syn_ack_seq.is_none() && rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
        f.last_active = now;
        let mss = f.mss.max(64);
        for _ in 0..16 {
            if *rx_budget == 0 {
                break;
            }
            let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
            let room = max_send.saturating_sub(f.unacked.len()).min(mss);
            if room == 0 {
                break;
            }
            let n = unsafe { libc::read(fd, pkt_buf.as_mut_ptr().cast(), room) };
            if n > 0 {
                let n = n as usize;
                let was_empty = f.unacked.is_empty();
                let seq = f.host_seq;
                f.host_seq = seq.wrapping_add(n as u32);
                f.unacked.extend(&pkt_buf[..n]);
                if was_empty {
                    f.last_ack_progress = now;
                    f.retransmit_at = now;
                }
                f.last_tx = now;
                let rx_win = tcp_recv_win(f);
                f.last_rx_win = rx_win;
                *rx_budget = rx_budget.saturating_sub(1);
                out_frames.push((
                    build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        seq,
                        f.guest_rcv_nxt,
                        TCP_ACK | TCP_PSH,
                        rx_win,
                        false,
                        &pkt_buf[..n],
                    ),
                    false,
                ));
                produced = true;
            } else if n == 0 {
                let seq = f.host_seq;
                f.host_fin_seq = Some(seq);
                f.host_seq = seq.wrapping_add(1);
                f.state = TcpState::FinSent;
                f.last_tx = now;
                if f.unacked.is_empty() {
                    f.retransmit_at = now;
                }
                let rx_win = tcp_recv_win(f);
                f.last_rx_win = rx_win;
                out_frames.push((
                    build_tcp_frame(
                        guest_mac,
                        k.remote_ip,
                        k.remote_port,
                        k.guest_ip,
                        k.guest_port,
                        seq,
                        f.guest_rcv_nxt,
                        TCP_FIN | TCP_ACK,
                        rx_win,
                        false,
                        &[],
                    ),
                    true,
                ));
                produced = true;
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                    out_frames.push((
                        build_tcp_frame(
                            guest_mac,
                            k.remote_ip,
                            k.remote_port,
                            k.guest_ip,
                            k.guest_port,
                            f.host_seq,
                            f.guest_rcv_nxt,
                            TCP_RST | TCP_ACK,
                            0,
                            false,
                            &[],
                        ),
                        true,
                    ));
                    dropped = true;
                    produced = true;
                }
                break;
            }
        }
    }

    (produced, dropped)
}

pub fn spawn_net_worker(
    host: Arc<NetHost>,
    wake_r: OwnedFd,
    mut link: impl GuestLink,
    fast_cores: bool,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name("kiri-net-io".into()).spawn(with_fast_cores(fast_cores, move || {
        let mut pollfds: Vec<libc::pollfd> = Vec::new();
        let mut tags: Vec<PollTag> = Vec::new();
        let mut pkt_buf = vec![0u8; 65536];
        let mut rr_cursor = 0usize;

        while !host.stop.load(Ordering::Acquire) {
            // Deliver any already-queued RX frames BEFORE building `pollfds` so
            // backpressured TCP sockets (when `rx_frames.len() >= 512`) regain
            // `POLLIN` immediately on both VirtioLink and SocketLink instead of
            // risking a `poll(-1)` stall.
            if host.has_rx() {
                link.deliver(&host);
            }
            let retransmit_or_reap_produced = {
                let mut g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let before = g.rx_frames.len();
                retransmit_tcp_frames(&mut g, now);
                if g.rx_frames.len() < RX_DATA_CAP {
                    let dns_keys: Vec<FlowKey> = g
                        .tcp
                        .iter()
                        .filter(|(_, f)| f.tcp_dns.as_ref().is_some_and(|d| !d.tx_buf.is_empty()))
                        .map(|(&k, _)| k)
                        .collect();
                    for k in dns_keys {
                        g.pump_tcp_dns(k);
                    }
                }
                g.reap_udp_flows(now);
                g.frags.reap(now);
                g.icmp.retain(|f| now.saturating_duration_since(f.last_active) < Duration::from_secs(15));
                g.reap_tcp_flows(now);
                g.rx_frames.len() > before
            };
            if retransmit_or_reap_produced {
                link.deliver(&host);
            }

            pollfds.clear();
            tags.clear();
            pollfds.push(libc::pollfd { fd: wake_r.as_raw_fd(), events: libc::POLLIN, revents: 0 });

            let poll_timeout_ms = {
                let g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let rx_has_room = g.rx_frames.len() < RX_DATA_CAP;
                for (&k, f) in &g.tcp {
                    let Some(fd) = f.fd.as_ref() else { continue };
                    let mut ev = 0i16;
                    match f.state {
                        TcpState::Connecting => ev |= libc::POLLOUT,
                        TcpState::Established => {
                            let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
                            if f.syn_ack_seq.is_none() && f.unacked.len() < max_send && rx_has_room {
                                ev |= libc::POLLIN;
                            }
                            if !f.to_host.is_empty() {
                                ev |= libc::POLLOUT;
                            }
                        }
                        TcpState::FinSent => {
                            if !f.to_host.is_empty() {
                                ev |= libc::POLLOUT;
                            }
                        }
                        TcpState::Closed => {}
                    }
                    if ev != 0 {
                        pollfds.push(libc::pollfd { fd: fd.as_raw_fd(), events: ev, revents: 0 });
                        tags.push(PollTag::Tcp(k, f.id));
                    }
                }
                // Suspend UDP/ICMP read interest while the guest RX queue is full
                // so readable host datagrams cannot spin `poll()` in a tight loop.
                if rx_has_room {
                    for (&k, f) in &g.udp {
                        pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                        tags.push(PollTag::Udp(k));
                    }
                    for (idx, f) in g.icmp.iter().enumerate() {
                        pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                        tags.push(PollTag::Icmp(idx));
                    }
                }
                next_poll_timeout_ms(&g)
            };
            // The link's own descriptor goes last, after the flows' (whose
            // slots `tags` numbers from 1).
            let link_slot = link.poll_fd().map(|(fd, events)| {
                pollfds.push(libc::pollfd { fd, events, revents: 0 });
                pollfds.len() - 1
            });

            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, poll_timeout_ms) };
            if rc <= 0 {
                continue;
            }
            if pollfds[0].revents & libc::POLLIN != 0 {
                let mut drain = [0u8; 64];
                while unsafe { libc::read(wake_r.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            }
            if let Some(slot) = link_slot
                && pollfds[slot].revents != 0
            {
                link.ready(&host, pollfds[slot].revents);
            }

            let mut produced = false;
            {
                let mut g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let guest_mac = g.guest_mac;
                let now = Instant::now();
                // Single ordered queue of `(frame, is_ctrl)` preserves wire order
                // (e.g. data before FIN) while letting control frames use RX_CTRL_CAP.
                let mut out_frames: Vec<(Vec<u8>, bool)> = Vec::new();
                let mut drop_tcp: Vec<FlowKey> = Vec::new();
                let mut done_icmp: Vec<usize> = Vec::new();
                let rx_base = g.rx_frames.len();
                let ntags = tags.len();
                let start = if ntags == 0 { 0 } else { rr_cursor % ntags };
                rr_cursor = rr_cursor.wrapping_add(1);

                for offset in 0..ntags {
                    let i = (start + offset) % ntags;
                    let tag = &tags[i];
                    let rev = pollfds[i + 1].revents;
                    if rev == 0 {
                        continue;
                    }
                    // Recompute remaining RX data budget from total queued frames
                    // (including control and ICMP frames already staged in `out_frames`)
                    // so `push_rx` never silently drops data already read from a socket.
                    let mut rx_budget = RX_DATA_CAP.saturating_sub(rx_base + out_frames.len());
                    match *tag {
                        PollTag::Tcp(k, tag_id) => {
                            let Some(f) = g.tcp.get_mut(&k) else { continue };
                            if f.id != tag_id {
                                continue;
                            }
                            let (p, drop_it) = process_tcp_poll_event_budgeted(
                                guest_mac,
                                k,
                                f,
                                rev,
                                now,
                                &mut pkt_buf,
                                &mut out_frames,
                                &mut rx_budget,
                            );
                            if p {
                                produced = true;
                            }
                            if drop_it {
                                drop_tcp.push(k);
                            }
                        }
                        PollTag::Udp(k) => {
                            let Some(f) = g.udp.get_mut(&k) else { continue };
                            // Bound per-tick datagrams per UDP flow so a noisy
                            // UDP stream cannot starve TCP/ARP/DHCP or spin the worker.
                            for _ in 0..MAX_UDP_RECV_PER_TICK {
                                if rx_base + out_frames.len() >= RX_DATA_CAP {
                                    break;
                                }
                                let mut from: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                                let mut from_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                                // Read up to MAX_UDP_PAYLOAD + 1 so datagrams larger than a single
                                // Ethernet MTU are detected and dropped rather than silently truncated.
                                let n = unsafe {
                                    libc::recvfrom(
                                        f.fd.as_raw_fd(),
                                        pkt_buf.as_mut_ptr().cast(),
                                        MAX_UDP_PAYLOAD + 1,
                                        0,
                                        (&mut from as *mut libc::sockaddr_storage).cast(),
                                        &mut from_len,
                                    )
                                };
                                if n > 0 {
                                    f.last_active = now;
                                    let len = n as usize;
                                    if len <= MAX_UDP_PAYLOAD && udp_reply_matches_peer_storage(&from, from_len, f.expected_peer_ip, f.expected_peer_port) {
                                        out_frames.push((
                                            build_udp_frame(
                                                guest_mac,
                                                f.reply_src_ip,
                                                f.reply_src_port,
                                                k.guest_ip,
                                                k.guest_port,
                                                &pkt_buf[..len],
                                            ),
                                            false,
                                        ));
                                        produced = true;
                                    }
                                } else {
                                    break;
                                }
                            }
                        }
                        PollTag::Icmp(idx) => {
                            if rx_base + out_frames.len() >= RX_DATA_CAP {
                                continue;
                            }
                            let Some(f) = g.icmp.get(idx) else { continue };
                            let n = unsafe { libc::recv(f.fd.as_raw_fd(), pkt_buf.as_mut_ptr().cast(), 1500, 0) };
                            if n > 0 {
                                let raw = &pkt_buf[..n as usize];
                                // macOS SOCK_DGRAM IPPROTO_ICMP returns the IPv4 header + ICMP payload.
                                let icmp_slice = if raw.len() >= 28 && (raw[0] >> 4) == 4 {
                                    let ihl = ((raw[0] & 0x0f) as usize) * 4;
                                    raw.get(ihl..).unwrap_or(raw)
                                } else {
                                    raw
                                };
                                if let Some(reply) = rewrite_icmp_reply(icmp_slice, f.guest_id) {
                                    out_frames.push((
                                        build_eth_ipv4(
                                            guest_mac,
                                            f.remote_ip,
                                            f.guest_ip,
                                            IPPROTO_ICMP,
                                            &reply,
                                        ),
                                        false,
                                    ));
                                    done_icmp.push(idx);
                                    produced = true;
                                }
                            }
                        }
                    }
                }

                for k in drop_tcp {
                    g.tcp.remove(&k);
                }
                done_icmp.sort_unstable();
                done_icmp.dedup();
                for idx in done_icmp.into_iter().rev() {
                    if idx < g.icmp.len() {
                        g.icmp.remove(idx);
                    }
                }
                for (frame, is_ctrl) in out_frames {
                    if is_ctrl {
                        g.push_rx_control(frame);
                    } else {
                        g.push_rx(frame);
                    }
                }
            }

            if produced {
                link.deliver(&host);
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The guest asking who has `GW_IP`.
    fn arp_request_for_gateway(mac: [u8; 6]) -> Vec<u8> {
        let mut arp = vec![0u8; 42];
        arp[0..6].fill(0xff);
        arp[6..12].copy_from_slice(&mac);
        arp[12..14].copy_from_slice(&ETH_P_ARP.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp[16..18].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        arp[18] = 6;
        arp[19] = 4;
        arp[20..22].copy_from_slice(&1u16.to_be_bytes());
        arp[22..28].copy_from_slice(&mac);
        arp[28..32].copy_from_slice(&GUEST_IP);
        arp[38..42].copy_from_slice(&GW_IP);
        arp
    }

    /// The Virtualization.framework path: a frame written to the VM's end of
    /// the socket pair reaches the stack, and its answer comes back there,
    /// one frame per datagram (#1467).
    #[test]
    fn a_socket_link_carries_frames_both_ways() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:ff", true, None).unwrap();
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        // SAFETY: a valid socket and a timeval-sized option value.
        unsafe {
            libc::setsockopt(
                vm.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let arp = arp_request_for_gateway(mac);
        // SAFETY: a valid socket and a buffer of `arp.len()` bytes.
        let sent = unsafe { libc::send(vm.as_raw_fd(), arp.as_ptr().cast(), arp.len(), 0) };
        assert_eq!(sent, arp.len() as isize);
        let mut reply = [0u8; 2048];
        // SAFETY: a valid socket and a buffer of `reply.len()` bytes.
        let n = unsafe { libc::recv(vm.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
        assert_eq!(n, 42, "one ARP reply, as one datagram");
        assert_eq!(&reply[0..6], &mac);
        assert_eq!(&reply[20..22], &2u16.to_be_bytes());
        assert_eq!(&reply[22..28], &GW_MAC);
        assert_eq!(&reply[28..32], &GW_IP);
        // Virtualization.framework's SocketNat leaves its worker at the ordinary class.
        {
            use std::os::unix::thread::JoinHandleExt;
            let tid = nat.worker.as_ref().unwrap().as_pthread_t();
            assert_eq!(crate::qos::class_of(tid), crate::qos::ORDINARY);
        }
        drop(nat);
    }

    /// `spawn_net_worker` runs at the QoS class configured by `fast_cores`.
    #[test]
    fn the_worker_asks_for_the_fast_cores() {
        use std::sync::mpsc;
        use crate::qos::{FAST, ORDINARY, class_here};

        struct ClassLink(mpsc::Sender<u32>);
        impl GuestLink for ClassLink {
            fn deliver(&mut self, host: &NetHost) {
                let _ = host.pop_rx();
                let _ = self.0.send(class_here());
            }
        }

        for (fast_cores, class) in [(true, FAST), (false, ORDINARY)] {
            let (host, wake_r) = NetHost::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x77], false, None).unwrap();
            let (tx, rx) = mpsc::channel();
            let worker = spawn_net_worker(Arc::clone(&host), wake_r, ClassLink(tx), fast_cores).unwrap();
            host.from_guest(&arp_request_for_gateway([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x77]));
            host.wake();
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(class), "fast_cores {fast_cores}");
            host.shutdown();
            let _ = worker.join();
        }
    }

    /// `DnsPool` workers (`kiri-dns-nat-*`) run at the QoS class configured by `fast_cores`.
    #[test]
    fn dns_pool_workers_run_at_the_class_they_were_given() {
        use std::sync::mpsc;
        use crate::qos::{FAST, ORDINARY, class_here};

        for (fast_cores, class) in [(true, FAST), (false, ORDINARY)] {
            let (tx, rx) = mpsc::channel();
            let resolver = DnsResolver(Arc::new(move |query, _, _| {
                let _ = tx.send(class_here());
                Some(query.to_vec())
            }));
            let (host, _wake_r) = NetHost::new_with_dns_qos(
                [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x78],
                false,
                None,
                Some(resolver),
                fast_cores,
            )
            .unwrap();
            let dns_query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
            let frame = build_udp_frame(GW_MAC, GUEST_IP, 53000, GW_IP, 53, &dns_query);
            host.from_guest(&frame);
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(class), "fast_cores {fast_cores}");
            host.shutdown();
        }
        // Virtualization.framework's SocketNat leaves its DNS pool workers at the ordinary class.
        let (tx, rx) = mpsc::channel();
        let resolver = DnsResolver(Arc::new(move |query, _, _| {
            let _ = tx.send(class_here());
            Some(query.to_vec())
        }));
        let (nat, _vm) = SocketNat::start_with_dns("aa:bb:cc:dd:ee:79", false, None, Some(resolver)).unwrap();
        let dns_query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1];
        nat.host.from_guest(&build_udp_frame(GW_MAC, GUEST_IP, 53001, GW_IP, 53, &dns_query));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(ORDINARY));
        drop(nat);
    }

    #[test]
    fn parses_mac_and_answers_arp_and_dhcp() {
        let mac = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(parse_mac("bad").is_err());

        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };

        // ARP request for GW_IP -> expects ARP reply
        st.handle_tx_frame(&arp_request_for_gateway(mac));
        let reply = st.rx_frames.pop_front().expect("ARP reply");
        assert_eq!(&reply[20..22], &2u16.to_be_bytes());
        assert_eq!(&reply[22..28], &GW_MAC);
        assert_eq!(&reply[28..32], &GW_IP);

        // DHCP DISCOVER -> expects broadcast DHCPOFFER assigning GUEST_IP
        let mut dhcp = vec![0u8; 244];
        dhcp[0] = 1;
        dhcp[4..8].copy_from_slice(&[1, 2, 3, 4]);
        dhcp[10] = 0x80; // BROADCAST flag
        dhcp[28..34].copy_from_slice(&mac);
        dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        dhcp[240..244].copy_from_slice(&[53, 1, 1, 255]);
        let req = build_udp_frame(GW_MAC, [0, 0, 0, 0], 68, [255, 255, 255, 255], 67, &dhcp);
        st.handle_tx_frame(&req);
        let offer = st.rx_frames.pop_front().expect("DHCP offer");
        assert_eq!(&offer[0..6], &[0xff; 6]);
        assert_eq!(&offer[ETH_HLEN + 16..ETH_HLEN + 20], &[255, 255, 255, 255]);
        assert_eq!(&offer[ETH_HLEN + 20 + 8 + 16..ETH_HLEN + 20 + 8 + 20], &GUEST_IP);

        // DHCP REQUEST (with BROADCAST flag and ciaddr=0) -> expects broadcast DHCPACK
        dhcp[242] = 3; // DHCPREQUEST
        let req2 = build_udp_frame(GW_MAC, [0, 0, 0, 0], 68, [255, 255, 255, 255], 67, &dhcp);
        st.handle_tx_frame(&req2);
        let ack = st.rx_frames.pop_front().expect("DHCP ack");
        assert_eq!(&ack[0..6], &[0xff; 6]);
        assert_eq!(&ack[ETH_HLEN + 16..ETH_HLEN + 20], &[255, 255, 255, 255]);
        assert_eq!(&ack[ETH_HLEN + 20 + 8 + 16..ETH_HLEN + 20 + 8 + 20], &GUEST_IP);
        assert_eq!(ack[ETH_HLEN + 20 + 8 + 242], 5); // DHCPACK
    }

    #[test]
    fn udp_nat_forwards_matching_peer_drops_spoofed_and_oversized_datagrams() {
        use std::net::UdpSocket;

        let make_sa = |ip: [u8; 4], port: u16| -> libc::sockaddr_storage {
            let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let sa = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip) },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&sa as *const libc::sockaddr_in).cast::<u8>(),
                    (&mut st as *mut libc::sockaddr_storage).cast::<u8>(),
                    std::mem::size_of::<libc::sockaddr_in>(),
                );
            }
            st
        };
        let sa_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let expect_ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 1], 5353), sa_len, expect_ip, 5353));
        assert!(!udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 2], 5353), sa_len, expect_ip, 5353));
        assert!(!udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 1], 5354), sa_len, expect_ip, 5353));
        assert!(!udp_reply_matches_peer_storage(&make_sa([127, 0, 0, 1], 5353), 4, expect_ip, 5353));

        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        srv.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let server_thread = thread::spawn(move || {
            let mut buf = [0u8; 256];
            for _ in 0..3 {
                let Ok((n, peer)) = srv.recv_from(&mut buf) else { break };
                match &buf[..n] {
                    b"ping" => { let _ = srv.send_to(b"pong", peer); }
                    b"big" => { let _ = srv.send_to(&vec![b'X'; MAX_UDP_PAYLOAD + 20], peer); }
                    b"after" => { let _ = srv.send_to(b"ok", peer); }
                    _ => {}
                }
            }
        });

        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:01", true, None).unwrap();
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                vm.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let send_udp = |payload: &[u8]| {
            let frame = build_udp_frame(GW_MAC, GUEST_IP, 40001, GW_IP, port, payload);
            let n = unsafe { libc::send(vm.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
            assert_eq!(n, frame.len() as isize);
        };
        let recv_udp_payload = || -> Vec<u8> {
            let mut buf = [0u8; 2048];
            let n = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert!(n > (ETH_HLEN + 20 + 8) as isize, "short UDP frame: {n}");
            let len = n as usize;
            assert_eq!(&buf[ETH_HLEN + 12..ETH_HLEN + 16], &GW_IP);
            buf[ETH_HLEN + 20 + 8..len].to_vec()
        };

        send_udp(b"ping");
        assert_eq!(recv_udp_payload(), b"pong");
        send_udp(b"big");
        thread::sleep(Duration::from_millis(50));
        send_udp(b"after");
        assert_eq!(recv_udp_payload(), b"ok");

        drop(nat);
        let _ = server_thread.join();
    }

    #[test]
    fn tcp_nat_enforces_flow_cap_and_to_host_buffer_bound() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };
        let (r_fd, w_fd) = make_wake_pipe().unwrap();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 50000, remote_ip: GW_IP, remote_port: 8080 };
        let now = Instant::now();
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w_fd),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 100,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::from(vec![b'a'; MAX_TCP_TO_HOST - 10]),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                retransmit_at: now,
                dup_acks: 0,
                last_ack_progress: now,
                zero_win_since: None,
                last_persist_probe: now,
                last_active: now,
            },
        );
        let syn_frame = build_tcp_frame(GW_MAC, GUEST_IP, 50001, GW_IP, 8080, 10, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
        st.handle_tcp_syn(GUEST_IP, 50001, GW_IP, 8080, 10, TCP_RECV_WIN, &syn_frame[ETH_HLEN + 20..], 20, 1);
        assert_eq!(st.tcp.len(), 1, "flow cap must reject excess SYN");
        let rst = st.rx_frames.pop_front().expect("RST frame on flow cap");
        assert_ne!(rst[ETH_HLEN + 20 + 13] & TCP_RST, 0, "expected TCP_RST when flow cap reached");

        // 2. Hard guest-to-host buffer cap + zero-window probe + drain window-update ACK.
        // Fill the pipe buffer first so the write stalls without closing the reader yet.
        let fill = [0u8; 4096];
        loop {
            let n = unsafe { libc::write(st.tcp.get(&key).unwrap().fd.as_ref().unwrap().as_raw_fd(), fill.as_ptr().cast(), fill.len()) };
            if n <= 0 {
                break;
            }
        }
        let data = vec![b'z'; 100];
        let seg = build_tcp_frame(GW_MAC, GUEST_IP, 50000, GW_IP, 8080, 1, 100, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, &data);
        st.handle_tx_frame(&seg);
        let flow = st.tcp.get(&key).expect("flow still tracked");
        assert_eq!(flow.to_host.len(), MAX_TCP_TO_HOST, "to_host must cap at MAX_TCP_TO_HOST");
        assert_eq!(flow.guest_rcv_nxt, 11, "must advance guest_rcv_nxt only by accepted bytes");
        assert_eq!(flow.last_rx_win, 0, "must advertise 0 receive window when full");
        let full_ack = st.rx_frames.pop_front().expect("zero-window ACK");
        assert_eq!(u16::from_be_bytes([full_ack[ETH_HLEN + 20 + 14], full_ack[ETH_HLEN + 20 + 15]]), 0);

        // Zero-window probe (0-byte segment with seq = guest_rcv_nxt - 1) must be ACKed.
        let zwp = build_tcp_frame(GW_MAC, GUEST_IP, 50000, GW_IP, 8080, 10, 100, TCP_ACK, TCP_RECV_WIN, false, &[]);
        st.handle_tx_frame(&zwp);
        let zwp_ack = st.rx_frames.pop_front().expect("zero-window probe must elicit pure ACK");
        assert_ne!(zwp_ack[ETH_HLEN + 20 + 13] & TCP_ACK, 0);

        // Drain the pipe reader so POLLOUT drain frees room in to_host and emits a window-update ACK.
        let mut sink = [0u8; 8192];
        loop {
            let n = unsafe { libc::read(r_fd.as_raw_fd(), sink.as_mut_ptr().cast(), sink.len()) };
            if n <= 0 {
                break;
            }
        }
        let flow = st.tcp.get_mut(&key).unwrap();
        let (reset, win_ack) = drain_tcp_and_maybe_ack(mac, key, flow);
        assert!(!reset, "healthy drain must not reset");
        let win_ack = win_ack.expect("drain after zero window must emit window-update ACK");
        let reopened = u16::from_be_bytes([win_ack[ETH_HLEN + 20 + 14], win_ack[ETH_HLEN + 20 + 15]]);
        assert!(reopened >= TCP_MSS as u16, "reopened window must be >= MSS, got {reopened}");
        drop(r_fd);
    }

    #[test]
    fn tcp_remote_first_close_reaps_flow_when_guest_acks_before_fin() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x03];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };
        let (_r_fd, w_fd) = make_wake_pipe().unwrap();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 51000, remote_ip: GW_IP, remote_port: 8080 };
        let now = Instant::now();
        // Remote already sent FIN at seq 200 -> host_seq = 201, state = FinSent.
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w_fd),
                tcp_dns: None,
                state: TcpState::FinSent,
                host_seq: 201,
                host_ack_from_guest: 200,
                guest_rcv_nxt: 50,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: Some(200),
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                retransmit_at: now,
                dup_acks: 0,
                last_ack_progress: now,
                zero_win_since: None,
                last_persist_probe: now,
                last_active: now,
            },
        );

        // Step 1: Guest ACKs host FIN first (ack = 201), without sending FIN yet.
        let ack_fin = build_tcp_frame(GW_MAC, GUEST_IP, 51000, GW_IP, 8080, 50, 201, TCP_ACK, TCP_RECV_WIN, false, &[]);
        st.handle_tx_frame(&ack_fin);
        let flow = st.tcp.get(&key).expect("flow must stay open until guest sends FIN");
        assert!(flow.host_fin_acked);
        assert_eq!(flow.state, TcpState::FinSent);

        // Step 2: Guest sends its own FIN -> must emit ACK and immediately reap the flow.
        let guest_fin = build_tcp_frame(GW_MAC, GUEST_IP, 51000, GW_IP, 8080, 50, 201, TCP_FIN | TCP_ACK, TCP_RECV_WIN, false, &[]);
        st.handle_tx_frame(&guest_fin);
        let ack = st.rx_frames.pop_front().expect("ACK for guest FIN");
        assert_ne!(ack[ETH_HLEN + 20 + 13] & TCP_ACK, 0);
        assert_eq!(u32::from_be_bytes(ack[ETH_HLEN + 20 + 8..ETH_HLEN + 20 + 12].try_into().unwrap()), 51);
        assert!(!st.tcp.contains_key(&key), "remote-first close must remove flow immediately after guest FIN");
    }

    #[test]
    fn tcp_retransmit_advertises_live_receive_window() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x04];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };
        let (_r_fd, w_fd) = make_wake_pipe().unwrap();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 52000, remote_ip: GW_IP, remote_port: 8080 };
        let old = Instant::now() - TCP_RETX_INTERVAL - Duration::from_millis(50);
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w_fd),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 110,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::from(vec![b'b'; MAX_TCP_TO_HOST]),
                unacked: VecDeque::from(b"0123456789".to_vec()),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: old,
                retransmit_at: old,
                dup_acks: 0,
                last_ack_progress: old,
                zero_win_since: None,
                last_persist_probe: old,
                last_active: old,
            },
        );

        retransmit_tcp_frames(&mut st, Instant::now());
        let retx = st.rx_frames.pop_front().expect("retransmit frame");
        let win = u16::from_be_bytes([retx[ETH_HLEN + 20 + 14], retx[ETH_HLEN + 20 + 15]]);
        assert_eq!(win, 0, "retransmit must advertise live 0 receive window when to_host is full");
        assert_eq!(st.tcp.get(&key).unwrap().last_rx_win, 0);

        // Drain 4096 bytes and retransmit again -> live window reflects freed space.
        let f = st.tcp.get_mut(&key).unwrap();
        f.to_host.drain(..4096);
        let past = Instant::now() - TCP_RETX_INTERVAL - Duration::from_millis(50);
        f.last_tx = past;
        f.retransmit_at = past;
        retransmit_tcp_frames(&mut st, Instant::now());
        let retx2 = st.rx_frames.pop_front().expect("second retransmit frame");
        let win2 = u16::from_be_bytes([retx2[ETH_HLEN + 20 + 14], retx2[ETH_HLEN + 20 + 15]]);
        assert_eq!(win2, 4096, "retransmit must advertise updated live receive window");
        assert_eq!(st.tcp.get(&key).unwrap().last_rx_win, 4096);
    }

    /// `KIRI_HOST_LOOPBACK=off` must also block guest TCP and UDP traffic to
    /// the userspace NAT gateway (`192.168.64.1`, non-53) as well as raw
    /// loopback/unspecified destinations, while keeping DNS on port 53 (#1527).
    #[test]
    fn gateway_and_loopback_respect_host_loopback_off() {
        use std::net::{TcpListener, UdpSocket};

        // Policy matrix: DNS port 53 always goes to upstream DNS; other gateway
        // ports only map to 127.0.0.1 when host_loopback is true; port 0 and
        // direct 127.0.0.0/8 or 0.0.0.0 destinations are always refused.
        assert_eq!(resolve_nat_dst(GW_IP, 53, false, || [1, 1, 1, 1]), Some([1, 1, 1, 1]));
        assert_eq!(resolve_nat_dst(GW_IP, 53, true, || [1, 1, 1, 1]), Some([1, 1, 1, 1]));
        assert_eq!(resolve_nat_dst(GW_IP, 8080, false, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst(GW_IP, 8080, true, || [1, 1, 1, 1]), Some([127, 0, 0, 1]));
        assert_eq!(resolve_nat_dst(GW_IP, 0, true, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([127, 0, 0, 1], 8080, false, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([127, 0, 0, 1], 8080, true, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([0, 0, 0, 0], 8080, false, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([0, 0, 0, 0], 8080, true, || [1, 1, 1, 1]), None);
        assert_eq!(resolve_nat_dst([93, 184, 216, 34], 443, false, || [1, 1, 1, 1]), Some([93, 184, 216, 34]));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let tcp_port = listener.local_addr().unwrap().port();

        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp_srv.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();

        // Direct NetState check with host_loopback=false: TCP SYN to GW_IP,
        // 127.0.0.1, and 0.0.0.0 must emit immediate RST+ACK and never dial.
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x05];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: false,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };
        for (i, dst) in [GW_IP, [127, 0, 0, 1], [0, 0, 0, 0]].into_iter().enumerate() {
            let syn = build_tcp_frame(GW_MAC, GUEST_IP, 53000 + i as u16, dst, tcp_port, 10, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
            st.handle_tx_frame(&syn);
            let rst = st.rx_frames.pop_front().expect("expected immediate RST+ACK");
            assert_eq!(rst[ETH_HLEN + 20 + 13], TCP_RST | TCP_ACK);
            assert!(st.tcp.is_empty(), "refused SYN to {dst:?} must not create a TCP flow");

            let udp = build_udp_frame(GW_MAC, GUEST_IP, 54000 + i as u16, dst, udp_port, b"probe");
            st.handle_tx_frame(&udp);
            assert!(st.udp.is_empty(), "refused UDP to {dst:?} must not create a UDP flow");
        }

        // End-to-end SocketNat worker with host_loopback=false also refuses gateway TCP & UDP.
        let (nat, vm) = SocketNat::start("aa:bb:cc:dd:ee:06", false, None).unwrap();
        let timeout = libc::timeval { tv_sec: 2, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                vm.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let syn = build_tcp_frame(GW_MAC, GUEST_IP, 55001, GW_IP, tcp_port, 10, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
        let sent = unsafe { libc::send(vm.as_raw_fd(), syn.as_ptr().cast(), syn.len(), 0) };
        assert_eq!(sent, syn.len() as isize);
        let mut reply = [0u8; 2048];
        let n = unsafe { libc::recv(vm.as_raw_fd(), reply.as_mut_ptr().cast(), reply.len(), 0) };
        assert!(n >= (ETH_HLEN + 20 + 20) as isize, "expected RST+ACK frame, got {n}");
        assert_eq!(reply[ETH_HLEN + 20 + 13], TCP_RST | TCP_ACK);

        let udp = build_udp_frame(GW_MAC, GUEST_IP, 55002, GW_IP, udp_port, b"probe");
        let sent = unsafe { libc::send(vm.as_raw_fd(), udp.as_ptr().cast(), udp.len(), 0) };
        assert_eq!(sent, udp.len() as isize);

        let mut buf = [0u8; 64];
        assert!(udp_srv.recv_from(&mut buf).is_err(), "UDP datagram to gateway reached 127.0.0.1 with host_loopback=false");
        assert!(listener.accept().is_err(), "TCP SYN to gateway reached 127.0.0.1 with host_loopback=false");
        drop(nat);
    }

    #[test]
    fn udp_dns_flows_expire_faster_and_cap_evicts_oldest_dns_first() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x07];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };
        let insert_flow = |st: &mut NetState, guest_port: u16, remote_ip: [u8; 4], remote_port: u16, last_active: Instant| {
            let (_r_fd, w_fd) = make_wake_pipe().unwrap();
            let key = FlowKey { guest_ip: GUEST_IP, guest_port, remote_ip, remote_port };
            st.udp.insert(
                key,
                UdpFlow {
                    fd: w_fd,
                    reply_src_ip: remote_ip,
                    reply_src_port: remote_port,
                    expected_peer_ip: IpAddr::V4(Ipv4Addr::from(remote_ip)),
                    expected_peer_port: remote_port,
                    last_active,
                },
            );
            key
        };

        // 1. DNS (port 53) flows reap after UDP_DNS_IDLE_TIMEOUT (10s), while
        // non-DNS UDP flows stay active until UDP_IDLE_TIMEOUT (60s).
        let base = Instant::now();
        let now = base + Duration::from_secs(60);
        let dns_expired = insert_flow(&mut st, 41001, [1, 1, 1, 1], 53, now - UDP_DNS_IDLE_TIMEOUT - Duration::from_secs(1));
        let dns_fresh = insert_flow(&mut st, 41002, [1, 1, 1, 1], 53, now - Duration::from_secs(2));
        let wg_active = insert_flow(&mut st, 41003, [9, 9, 9, 9], 51820, now - UDP_DNS_IDLE_TIMEOUT - Duration::from_secs(5));
        st.reap_udp_flows(now);
        assert!(!st.udp.contains_key(&dns_expired), "port 53 flow older than UDP_DNS_IDLE_TIMEOUT must expire");
        assert!(st.udp.contains_key(&dns_fresh), "fresh port 53 flow must stay");
        assert!(st.udp.contains_key(&wg_active), "non-DNS UDP flow younger than UDP_IDLE_TIMEOUT must stay");

        // 2. When full of active flows, eviction picks the flow closest to its
        // own expiry: an older port 53 flow (5s left) is evicted before a
        // healthy non-DNS tunnel (40s left).
        st.udp.clear();
        let old_tunnel = insert_flow(&mut st, 42001, [9, 9, 9, 9], 1194, now - Duration::from_secs(20));
        let older_dns = insert_flow(&mut st, 42002, [1, 1, 1, 1], 53, now - Duration::from_secs(5));
        let newer_dns = insert_flow(&mut st, 42003, [8, 8, 8, 8], 53, now - Duration::from_secs(1));
        assert!(st.make_room_for_udp_flow(3, now));
        assert_eq!(st.udp.len(), 2);
        assert!(st.udp.contains_key(&old_tunnel), "persistent non-DNS flow with more TTL left must be preserved");
        assert!(!st.udp.contains_key(&older_dns), "port 53 flow closest to expiry must be evicted first");
        assert!(st.udp.contains_key(&newer_dns), "newer port 53 flow must remain");

        // 3. A fresh DNS query must not be starved by nearly-expired non-DNS flows:
        // stale non-DNS (55s idle -> 5s left) is evicted before fresh DNS (1s idle -> 9s left).
        st.udp.clear();
        let stale_non_dns = insert_flow(&mut st, 42501, [9, 9, 9, 9], 3478, now - Duration::from_secs(55));
        let mid_non_dns = insert_flow(&mut st, 42502, [9, 9, 9, 9], 1194, now - Duration::from_secs(30));
        let fresh_dns = insert_flow(&mut st, 42503, [1, 1, 1, 1], 53, now - Duration::from_secs(1));
        assert!(st.make_room_for_udp_flow(3, now));
        assert_eq!(st.udp.len(), 2);
        assert!(!st.udp.contains_key(&stale_non_dns), "nearly-expired non-DNS flow must be evicted before a fresh DNS query");
        assert!(st.udp.contains_key(&mid_non_dns), "mid-aged non-DNS flow must remain");
        assert!(st.udp.contains_key(&fresh_dns), "fresh DNS query must survive eviction");

        // 4. EMFILE/ENFILE descriptor recovery: reaps expired flows without evicting
        // live flows, evicts one soonest-expiring flow when nothing is expired, and
        // returns false when the table is empty.
        st.udp.clear();
        assert!(!st.free_one_udp_fd(now), "empty table cannot free a descriptor");
        let exp_dns = insert_flow(&mut st, 42801, [1, 1, 1, 1], 53, now - UDP_DNS_IDLE_TIMEOUT - Duration::from_secs(1));
        let keep_live = insert_flow(&mut st, 42802, [9, 9, 9, 9], 1194, now - Duration::from_secs(2));
        assert!(st.free_one_udp_fd(now));
        assert!(!st.udp.contains_key(&exp_dns), "expired flow must be reaped");
        assert!(st.udp.contains_key(&keep_live), "live flow must stay when reaping already freed a descriptor");
        assert!(st.free_one_udp_fd(now), "with only live flows left, one must be evicted");
        assert!(st.udp.is_empty());

        // 5. A failed connect() at cap must not evict an existing flow.
        st.udp.clear();
        let kept_a = insert_flow(&mut st, 42901, [9, 9, 9, 9], 3478, base);
        let kept_b = insert_flow(&mut st, 42902, [9, 9, 9, 9], 1194, base);
        let bad_query = build_udp_frame(GW_MAC, GUEST_IP, 42903, GW_IP, 9999, b"connect-fail");
        let mut connect_called = false;
        st.handle_udp_with(GUEST_IP, GW_IP, &bad_query[ETH_HLEN + 20..], 2, |_, _| {
            connect_called = true;
            -1
        });
        assert!(connect_called, "destination must reach connect_fn");
        assert_eq!(st.udp.len(), 2);
        assert!(st.udp.contains_key(&kept_a));
        assert!(st.udp.contains_key(&kept_b));

        // 6. When no port 53 flows exist, eviction picks the soonest-expiring flow,
        // and handle_udp_with_cap accepts a brand-new UDP flow at cap (#1567).
        st.udp.clear();
        let live_now = Instant::now();
        let oldest_non_dns = insert_flow(&mut st, 43001, [9, 9, 9, 9], 3478, live_now - Duration::from_secs(10));
        let newer_non_dns = insert_flow(&mut st, 43002, [9, 9, 9, 9], 1194, live_now - Duration::from_secs(2));
        let dns_srv = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_port = dns_srv.local_addr().unwrap().port();
        dns_srv.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let query = build_udp_frame(GW_MAC, GUEST_IP, 43003, GW_IP, srv_port, b"dns-cap-test");
        st.handle_udp_with_cap(GUEST_IP, GW_IP, &query[ETH_HLEN + 20..], 2);
        assert_eq!(st.udp.len(), 2, "table must stay bounded at cap");
        assert!(!st.udp.contains_key(&oldest_non_dns), "oldest flow must be evicted at cap");
        assert!(st.udp.contains_key(&newer_non_dns), "newer flow must stay");
        let mut recv_buf = [0u8; 64];
        let (n, _) = dns_srv.recv_from(&mut recv_buf).expect("new UDP flow after eviction must forward packet");
        assert_eq!(&recv_buf[..n], b"dns-cap-test");
    }

    #[test]
    fn tcp_retransmits_syn_ack_and_fin_dedups_syn_and_protects_control_frames() {
        // 1. Sockets and wake pipes must have FD_CLOEXEC set.
        let sock = make_nonblock_sock(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap();
        let (wr, ww) = make_wake_pipe().unwrap();
        for fd in [sock.as_raw_fd(), wr.as_raw_fd(), ww.as_raw_fd()] {
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert_ne!(fl & libc::FD_CLOEXEC, 0, "usernet fd must have FD_CLOEXEC");
        }
        drop((sock, wr, ww));

        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x08];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };

        // 2. Retransmitted SYN while Connecting must keep the existing socket and ISN.
        let (_r1, w1) = make_wake_pipe().unwrap();
        let orig_fd = w1.as_raw_fd();
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 56001, remote_ip: GW_IP, remote_port: 8080 };
        let now = Instant::now();
        st.tcp.insert(
            key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w1),
                tcp_dns: None,
                state: TcpState::Connecting,
                host_seq: 0x1234_5678,
                host_ack_from_guest: 0x1234_5678,
                guest_rcv_nxt: 101,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                retransmit_at: now,
                dup_acks: 0,
                last_ack_progress: now,
                zero_win_since: None,
                last_persist_probe: now,
                last_active: now,
            },
        );
        let dup_syn = build_tcp_frame(GW_MAC, GUEST_IP, 56001, GW_IP, 8080, 100, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
        st.tcp.get_mut(&key).unwrap().last_active = now - Duration::from_secs(10);
        let before_active = st.tcp.get(&key).unwrap().last_active;
        st.handle_tx_frame(&dup_syn);
        let f = st.tcp.get(&key).expect("connecting flow must survive duplicate SYN");
        assert_eq!(f.fd.as_ref().unwrap().as_raw_fd(), orig_fd, "duplicate SYN must not replace connecting socket");
        assert_eq!(f.host_seq, 0x1234_5678, "duplicate SYN must not change ISN");
        assert_eq!(f.last_active, before_active, "duplicate SYN must not reset connect timeout");

        // 3. Unacked FIN must be retransmitted by retransmit_tcp_frames.
        st.rx_frames.clear();
        {
            let f = st.tcp.get_mut(&key).unwrap();
            f.state = TcpState::FinSent;
            f.host_seq = 201;
            f.host_ack_from_guest = 200;
            f.host_fin_seq = Some(200);
            f.host_fin_acked = false;
            let past = now - TCP_RETX_INTERVAL - Duration::from_millis(50);
            f.last_tx = past;
            f.retransmit_at = past;
        }
        retransmit_tcp_frames(&mut st, now);
        let fin_retx = st.rx_frames.pop_front().expect("unacked FIN must be retransmitted");
        assert_eq!(fin_retx[ETH_HLEN + 20 + 13] & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

        // 4. handle_tcp hitting EPIPE in FinSent immediately RSTs and removes
        //    the flow (in Established it preserves the flow so the poll worker
        //    can drain unread peer response bytes first).
        st.rx_frames.clear();
        let (r_closed, w_broken) = make_wake_pipe().unwrap();
        drop(r_closed); // closes read end so write() fails with EPIPE
        let epipe_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56002, remote_ip: GW_IP, remote_port: 8081 };
        st.tcp.insert(
            epipe_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w_broken),
                tcp_dns: None,
                state: TcpState::FinSent,
                host_seq: 501,
                host_ack_from_guest: 500,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: Some(500),
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                retransmit_at: now,
                dup_acks: 0,
                last_ack_progress: now,
                zero_win_since: None,
                last_persist_probe: now,
                last_active: now,
            },
        );
        let data_seg = build_tcp_frame(GW_MAC, GUEST_IP, 56002, GW_IP, 8081, 1, 500, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, b"hello");
        st.handle_tx_frame(&data_seg);
        assert!(!st.tcp.contains_key(&epipe_key), "EPIPE in FinSent must remove flow");
        let rst = st.rx_frames.pop_front().expect("EPIPE in FinSent must emit RST");
        assert_ne!(rst[ETH_HLEN + 20 + 13] & TCP_RST, 0);

        // 5. Unacked SYN+ACK must be retransmitted, and control frames must survive RX_DATA_CAP saturation.
        st.rx_frames.clear();
        for _ in 0..RX_DATA_CAP {
            st.push_rx(vec![0u8; 60]);
        }
        assert_eq!(st.rx_frames.len(), RX_DATA_CAP);
        let (_r2, w2) = make_wake_pipe().unwrap();
        let syn_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56003, remote_ip: GW_IP, remote_port: 8082 };
        let old = now - TCP_RETX_INTERVAL - Duration::from_millis(50);
        st.tcp.insert(
            syn_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w2),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 901,
                host_ack_from_guest: 900,
                guest_rcv_nxt: 11,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: Some(900),
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: old,
                retransmit_at: old,
                dup_acks: 0,
                last_ack_progress: old,
                zero_win_since: None,
                last_persist_probe: old,
                last_active: old,
            },
        );
        retransmit_tcp_frames(&mut st, now);
        assert_eq!(st.rx_frames.len(), RX_DATA_CAP + 1, "SYN+ACK control retransmit must not be dropped at RX_DATA_CAP");
        let syn_ack = st.rx_frames.back().unwrap();
        assert_eq!(syn_ack[ETH_HLEN + 20 + 13], TCP_SYN | TCP_ACK);

        // 6. Half-open unacked SYN+ACK and stalled unacked data MUST be reaped with RST,
        //    while truly idle Established TCP connections survive past 300s and sleep (-1).
        let after_timeout = now + TCP_CONNECT_TIMEOUT + Duration::from_secs(1);
        st.rx_frames.clear();
        st.reap_tcp_flows(after_timeout);
        assert!(!st.tcp.contains_key(&syn_key), "unacked SYN+ACK must expire at TCP_CONNECT_TIMEOUT");
        assert!(st.rx_frames.back().is_some_and(|f| f[ETH_HLEN + 20 + 13] & TCP_RST != 0));

        // Stalled unacked data also reaps after TCP_UNACKED_TIMEOUT with RST.
        let (_r3, w3) = make_wake_pipe().unwrap();
        let unacked_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56004, remote_ip: GW_IP, remote_port: 8083 };
        st.tcp.insert(
            unacked_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w3),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 110,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::from(b"0123456789".to_vec()),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                retransmit_at: now,
                dup_acks: 0,
                last_ack_progress: now,
                zero_win_since: None,
                last_persist_probe: now,
                last_active: now,
            },
        );
        st.rx_frames.clear();
        st.reap_tcp_flows(now + TCP_UNACKED_TIMEOUT + Duration::from_secs(1));
        assert!(!st.tcp.contains_key(&unacked_key), "stalled unacked data must expire with RST");
        assert!(st.rx_frames.back().is_some_and(|f| f[ETH_HLEN + 20 + 13] & TCP_RST != 0));

        // Truly idle Established TCP flow (no pending SYN+ACK, no unacked data, no guest_fin) survives 600s.
        st.tcp.clear();
        st.rx_frames.clear();
        let (_r4, w4) = make_wake_pipe().unwrap();
        let idle_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56005, remote_ip: GW_IP, remote_port: 8084 };
        st.tcp.insert(
            idle_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w4),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 100,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                retransmit_at: now,
                dup_acks: 0,
                last_ack_progress: now,
                zero_win_since: None,
                last_persist_probe: now,
                last_active: now,
            },
        );
        // Half-closed guest_fin flow expires at TCP_FIN_TIMEOUT with RST.
        let (_r5, w5) = make_wake_pipe().unwrap();
        let gfin_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56006, remote_ip: GW_IP, remote_port: 8085 };
        st.tcp.insert(
            gfin_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w5),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 100,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: true,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: now,
                retransmit_at: now,
                dup_acks: 0,
                last_ack_progress: now,
                zero_win_since: None,
                last_persist_probe: now,
                last_active: now,
            },
        );
        assert_eq!(next_poll_timeout_ms(&st), 1000, "guest_fin flow needs reap wakeup");
        st.reap_tcp_flows(now + Duration::from_secs(600));
        assert!(!st.tcp.contains_key(&gfin_key), "half-closed guest_fin flow must expire at TCP_FIN_TIMEOUT");
        assert!(st.rx_frames.back().is_some_and(|f| f[ETH_HLEN + 20 + 13] & TCP_RST != 0));
        st.rx_frames.clear();
        assert!(st.tcp.contains_key(&idle_key), "idle Established TCP flow must survive past 300s");
        assert_eq!(next_poll_timeout_ms(&st), -1);

        // 7. RFC 1122 4.2.2.17: a valid zero-window ACK refreshes `last_ack_progress`
        // so a guest under receive-buffer pressure is not killed at TCP_UNACKED_TIMEOUT.
        let (_r6, w6) = make_wake_pipe().unwrap();
        let zwin_key = FlowKey { guest_ip: GUEST_IP, guest_port: 56007, remote_ip: GW_IP, remote_port: 8086 };
        let stale_ack = Instant::now() - TCP_UNACKED_TIMEOUT - Duration::from_secs(5);
        st.tcp.insert(
            zwin_key,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(w6),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 110,
                host_ack_from_guest: 100,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::from(b"0123456789".to_vec()),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: stale_ack,
                retransmit_at: stale_ack,
                dup_acks: 0,
                last_ack_progress: stale_ack,
                zero_win_since: None,
                last_persist_probe: stale_ack,
                last_active: stale_ack,
            },
        );
        let zwin_ack = build_tcp_frame(GW_MAC, GUEST_IP, 56007, GW_IP, 8086, 1, 100, TCP_ACK, 0, false, &[]);
        st.handle_tx_frame(&zwin_ack);
        st.reap_tcp_flows(Instant::now());
        assert!(st.tcp.contains_key(&zwin_key), "zero-window ACK must keep unacked flow alive");
    }

    #[test]
    fn tcp_pollhup_delivers_peer_response_before_teardown() {
        // Use a non-blocking stream socketpair with SO_NOSIGPIPE so dropping the
        // peer deterministically forces write() -> EPIPE while leaving unread
        // peer response bytes queued in the kernel receive buffer.
        let make_stream_pair = || -> (OwnedFd, OwnedFd) {
            let mut fds = [0 as libc::c_int; 2];
            assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) }, 0);
            let a = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let b = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let one: libc::c_int = 1;
            let sz: libc::c_int = 128 * 1024;
            for fd in [&a, &b] {
                unsafe {
                    libc::setsockopt(
                        fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_NOSIGPIPE,
                        (&one as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                        libc::setsockopt(
                            fd.as_raw_fd(),
                            libc::SOL_SOCKET,
                            opt,
                            (&sz as *const libc::c_int).cast(),
                            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                        );
                    }
                    let fl = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
                    assert!(libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) >= 0);
                }
            }
            (a, b)
        };

        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0a];
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 58001, remote_ip: GW_IP, remote_port: 8080 };
        let mut pkt_buf = vec![0u8; 65536];

        // Case 1: Peer sends HTTP 413 and closes while guest still has buffered upload bytes.
        let (local, peer) = make_stream_pair();
        let reply = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n";
        let wn = unsafe { libc::write(peer.as_raw_fd(), reply.as_ptr().cast(), reply.len()) };
        assert_eq!(wn, reply.len() as isize);
        // Shut down both directions explicitly so a parallel test's fork/exec
        // cannot delay EPIPE/EOF by transiently holding a dup of `peer`.
        unsafe {
            libc::shutdown(peer.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer);

        let mut flow = TcpFlow {
            id: next_tcp_flow_id(),
            fd: Some(local),
            tcp_dns: None,
            state: TcpState::Established,
            host_seq: 1000,
            host_ack_from_guest: 1000,
            guest_rcv_nxt: 50,
            guest_win: 65535,
            mss: TCP_MSS,
            guest_wscale: 0,
                host_wscale: 0,
            to_host: VecDeque::from(vec![b'x'; MAX_TCP_TO_HOST]),
            unacked: VecDeque::new(),
            syn_ack_seq: None,
            guest_fin: false,
            host_fin_seq: None,
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: 0,
            last_tx: Instant::now(),
                retransmit_at: Instant::now(),
                dup_acks: 0,
            last_ack_progress: Instant::now(),
            zero_win_since: None,
            last_persist_probe: Instant::now(),
            last_active: Instant::now(),
        };
        let mut out_frames = Vec::new();
        let (produced, dropped) = process_tcp_poll_event(
            mac,
            key,
            &mut flow,
            libc::POLLIN | libc::POLLHUP,
            Instant::now(),
            &mut pkt_buf,
            &mut out_frames,
        );
        assert!(produced);
        assert!(flow.to_host.is_empty(), "EPIPE must clear to_host to prevent POLLOUT spin");
        assert!(!dropped, "clean EOF after unread 413 should transition to FinSent, not bare RST");
        assert_eq!(flow.state, TcpState::FinSent);
        assert_eq!(out_frames.len(), 2, "must emit exact [DATA(413), FIN] without a spurious window ACK");
        assert_eq!(&out_frames[0].0[ETH_HLEN + 20 + 20..], reply);
        assert_eq!(out_frames[1].0[ETH_HLEN + 20 + 13] & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

        // Case 2: Peer closes with no unread data while flow is already in FinSent -> must RST and drop.
        let (local2, peer2) = make_stream_pair();
        unsafe {
            libc::shutdown(peer2.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local2.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer2);
        let mut flow2 = TcpFlow {
            id: next_tcp_flow_id(),
            fd: Some(local2),
            tcp_dns: None,
            state: TcpState::FinSent,
            host_seq: 2000,
            host_ack_from_guest: 1999,
            guest_rcv_nxt: 60,
            guest_win: 65535,
            mss: TCP_MSS,
            guest_wscale: 0,
                host_wscale: 0,
            to_host: VecDeque::from(b"late-upload".to_vec()),
            unacked: VecDeque::new(),
            syn_ack_seq: None,
            guest_fin: false,
            host_fin_seq: Some(1999),
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: TCP_RECV_WIN,
            last_tx: Instant::now(),
                retransmit_at: Instant::now(),
                dup_acks: 0,
            last_ack_progress: Instant::now(),
            zero_win_since: None,
            last_persist_probe: Instant::now(),
            last_active: Instant::now(),
        };
        out_frames.clear();
        let (produced2, dropped2) = process_tcp_poll_event(
            mac,
            key,
            &mut flow2,
            libc::POLLHUP,
            Instant::now(),
            &mut pkt_buf,
            &mut out_frames,
        );
        assert!(produced2);
        assert!(dropped2, "EPIPE in FinSent with nothing to read must emit RST and drop flow");
        assert_eq!(out_frames.len(), 1);
        assert_ne!(out_frames[0].0[ETH_HLEN + 20 + 13] & TCP_RST, 0);

        // Case 3: Zero guest window at EPIPE must NOT RST/drop the flow; once
        // the window reopens, the unread 413 response + FIN are delivered.
        let (local3, peer3) = make_stream_pair();
        assert_eq!(unsafe { libc::write(peer3.as_raw_fd(), reply.as_ptr().cast(), reply.len()) }, reply.len() as isize);
        unsafe {
            libc::shutdown(peer3.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local3.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer3);
        let mut flow3 = TcpFlow {
            id: next_tcp_flow_id(),
            fd: Some(local3),
            tcp_dns: None,
            state: TcpState::Established,
            host_seq: 3000,
            host_ack_from_guest: 3000,
            guest_rcv_nxt: 70,
            guest_win: 0, // zero window at the moment of EPIPE
            mss: TCP_MSS,
            guest_wscale: 0,
                host_wscale: 0,
            to_host: VecDeque::from(b"blocked-upload".to_vec()),
            unacked: VecDeque::new(),
            syn_ack_seq: None,
            guest_fin: false,
            host_fin_seq: None,
            host_fin_acked: false,
            host_write_closed: false,
            last_rx_win: TCP_RECV_WIN,
            last_tx: Instant::now(),
                retransmit_at: Instant::now(),
                dup_acks: 0,
            last_ack_progress: Instant::now(),
            zero_win_since: None,
            last_persist_probe: Instant::now(),
            last_active: Instant::now(),
        };
        out_frames.clear();
        let (_, dropped3) = process_tcp_poll_event(mac, key, &mut flow3, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
        assert!(!dropped3, "zero guest window at EPIPE must not RST/drop unread peer response");
        assert!(flow3.host_write_closed);
        assert!(flow3.to_host.is_empty());
        flow3.guest_win = 65535;
        let (produced3b, dropped3b) = process_tcp_poll_event(mac, key, &mut flow3, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
        assert!(produced3b && !dropped3b);
        assert_eq!(flow3.state, TcpState::FinSent);
        assert_eq!(&out_frames[0].0[ETH_HLEN + 20 + 20..], reply);
        assert_eq!(out_frames[1].0[ETH_HLEN + 20 + 13] & (TCP_FIN | TCP_ACK), TCP_FIN | TCP_ACK);

        // Case 4: Guest upload arrives BEFORE poll AND reply exceeds one pass
        // (> 16 * TCP_MSS = 23,360 bytes), with another guest upload between passes.
        let (local4, peer4) = make_stream_pair();
        let big_reply: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut written = 0usize;
        while written < big_reply.len() {
            let n = unsafe { libc::write(peer4.as_raw_fd(), big_reply[written..].as_ptr().cast(), big_reply.len() - written) };
            assert!(n > 0);
            written += n as usize;
        }
        unsafe {
            libc::shutdown(peer4.as_raw_fd(), libc::SHUT_WR);
            libc::shutdown(local4.as_raw_fd(), libc::SHUT_WR);
        }
        drop(peer4);
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };
        let key4 = FlowKey { guest_ip: GUEST_IP, guest_port: 58004, remote_ip: GW_IP, remote_port: 8080 };
        st.tcp.insert(
            key4,
            TcpFlow {
                id: next_tcp_flow_id(),
                fd: Some(local4),
                tcp_dns: None,
                state: TcpState::Established,
                host_seq: 4000,
                host_ack_from_guest: 4000,
                guest_rcv_nxt: 1,
                guest_win: 65535,
                mss: TCP_MSS,
                guest_wscale: 0,
                host_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                syn_ack_seq: None,
                guest_fin: false,
                host_fin_seq: None,
                host_fin_acked: false,
                host_write_closed: false,
                last_rx_win: TCP_RECV_WIN,
                last_tx: Instant::now(),
                retransmit_at: Instant::now(),
                dup_acks: 0,
                last_ack_progress: Instant::now(),
                zero_win_since: None,
                last_persist_probe: Instant::now(),
                last_active: Instant::now(),
            },
        );
        // Guest upload segment arrives before poll -> hits EPIPE, marks host_write_closed, keeps flow.
        let early_up = build_tcp_frame(GW_MAC, GUEST_IP, 58004, GW_IP, 8080, 1, 4000, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, b"early-upload");
        st.handle_tx_frame(&early_up);
        assert!(st.tcp.get(&key4).is_some_and(|f| f.host_write_closed && f.to_host.is_empty()));

        // Pass 1 drains first 16 * TCP_MSS bytes.
        let mut received = Vec::new();
        out_frames.clear();
        {
            let f = st.tcp.get_mut(&key4).unwrap();
            let (p, d) = process_tcp_poll_event(mac, key4, f, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
            assert!(p && !d);
            assert_eq!(f.state, TcpState::Established);
        }
        for (frame, _) in out_frames.drain(..) {
            received.extend_from_slice(&frame[ETH_HLEN + 20 + 20..]);
        }
        assert_eq!(received.len(), 16 * TCP_MSS);

        // Guest ACKs pass 1 data and sends another upload segment between passes -> must NOT reset.
        let ack_seq = 4000u32.wrapping_add(received.len() as u32);
        let mid_up = build_tcp_frame(GW_MAC, GUEST_IP, 58004, GW_IP, 8080, 13, ack_seq, TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, b"mid-upload");
        st.handle_tx_frame(&mid_up);
        assert!(st.tcp.contains_key(&key4), "subsequent guest upload must be discarded without resetting unread reply");

        // Pass 2 drains remaining bytes + FIN.
        {
            let f = st.tcp.get_mut(&key4).unwrap();
            let (p, d) = process_tcp_poll_event(mac, key4, f, libc::POLLIN | libc::POLLHUP, Instant::now(), &mut pkt_buf, &mut out_frames);
            assert!(p && !d);
            assert_eq!(f.state, TcpState::FinSent);
        }
        let mut saw_fin = false;
        for (frame, _) in out_frames.drain(..) {
            let flags = frame[ETH_HLEN + 20 + 13];
            if flags & TCP_FIN != 0 {
                saw_fin = true;
            } else {
                received.extend_from_slice(&frame[ETH_HLEN + 20 + 20..]);
            }
        }
        assert!(saw_fin);
        assert_eq!(received, big_reply, "full 32 KiB reply must arrive byte-for-byte intact");
    }

    #[test]
    fn udp_flow_key_isolates_gateway_dns_from_direct_ip() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x09];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
            reset_gen: 0,
        };
        let upstream = [8, 8, 8, 8];
        // Same guest port 57001 sending to GW_IP:53 and directly to upstream:53 must NOT collide.
        let q1 = build_udp_frame(GW_MAC, GUEST_IP, 57001, GW_IP, 53, b"q1");
        let q2 = build_udp_frame(GW_MAC, GUEST_IP, 57001, upstream, 53, b"q2");
        st.handle_udp_with_ip_and_dns(
            GUEST_IP,
            GW_IP,
            &q1[ETH_HLEN + 20..],
            MAX_UDP_FLOWS,
            || IpAddr::V4(Ipv4Addr::from(upstream)),
            |_, _, _| 0,
        );
        st.handle_udp_with_ip_and_dns(
            GUEST_IP,
            upstream,
            &q2[ETH_HLEN + 20..],
            MAX_UDP_FLOWS,
            || IpAddr::V4(Ipv4Addr::from(upstream)),
            |_, _, _| 0,
        );
        assert_eq!(st.udp.len(), 2, "GW_IP:53 and direct upstream:53 must have distinct UDP flow keys");

        // Changing upstream DNS (e.g. Wi-Fi/VPN switch) replaces the existing GW_IP:53 flow.
        let new_upstream = [9, 9, 9, 9];
        st.handle_udp_with_ip_and_dns(
            GUEST_IP,
            GW_IP,
            &q1[ETH_HLEN + 20..],
            MAX_UDP_FLOWS,
            || IpAddr::V4(Ipv4Addr::from(new_upstream)),
            |_, _, _| 0,
        );
        let gw_key = FlowKey { guest_ip: GUEST_IP, guest_port: 57001, remote_ip: GW_IP, remote_port: 53 };
        assert_eq!(st.udp.get(&gw_key).unwrap().expected_peer_ip, IpAddr::V4(Ipv4Addr::from(new_upstream)));

        // ICMP Echo Reply rewrites guest_id; ICMP Dest Unreachable preserves bytes 4..6 (MTU/unused).
        let echo_reply = [0u8, 0, 0, 0, 0x11, 0x22, 0x00, 0x01];
        let rewritten_echo = rewrite_icmp_reply(&echo_reply, 0xabcd).unwrap();
        assert_eq!(&rewritten_echo[4..6], &[0xab, 0xcd]);
        let dest_unreach = [3u8, 4, 0, 0, 0x00, 0x00, 0x05, 0xdc];
        let rewritten_err = rewrite_icmp_reply(&dest_unreach, 0xabcd).unwrap();
        assert_eq!(&rewritten_err[4..6], &[0x00, 0x00], "ICMP error must not overwrite bytes 4..6");

        // Host DNS parser honors loopback only when allowed (#1527 / #760), skips
        // link-local IPv6 (fe80::1%en0), and uses global IPv6 without leaking to 1.1.1.1.
        assert_eq!(read_host_dns_from("nameserver 127.0.0.1\n", true), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(read_host_dns_from("nameserver 127.0.0.1\n", false), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(read_host_dns_from("nameserver ::1\n", false), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            read_host_dns_from("nameserver fe80::1%en0\nnameserver 2001:4860:4860::8888\n", true),
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap())
        );
        assert_eq!(read_host_dns_from("nameserver fe80::1%en0\n", true), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(read_host_dns_from("# empty\n", true), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));

        // Port-53 relay loop guard (#760) suppresses loopback DNS dynamically.
        assert!(st.allow_loopback_dns());
        enter_skip_loopback_dns();
        assert!(!st.allow_loopback_dns());
        leave_skip_loopback_dns();
        assert!(st.allow_loopback_dns());
    }

    #[test]
    fn gateway_rewrite_refuses_container_domain_router_ports() {
        let is_router: fn(u16) -> bool = |p| matches!(p, 80 | 443 | 8080);
        // Domain-router ports on GW_IP are refused even when host_loopback is enabled.
        for port in [80u16, 443, 8080] {
            assert_eq!(
                resolve_nat_dst_ip(GW_IP, port, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                None,
                "GW_IP:{port} must not reach the domain router"
            );
        }
        // Non-router loopback ports and DNS port 53 remain allowed when host_loopback is on.
        assert_eq!(
            resolve_nat_dst_ip(GW_IP, 5432, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            resolve_nat_dst_ip(GW_IP, 53, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        );
        // External IPs on port 80/443 are unaffected by the local router-port guard.
        assert_eq!(
            resolve_nat_dst_ip([93, 184, 216, 34], 443, true, Some(is_router), || IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );

        // End-to-end TCP SYN to GW_IP on a router port receives RST and creates no flow.
        let mut st = NetState {
            guest_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x10],
            host_loopback: true,
            router_port: Some(is_router),
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1000,
            reset_gen: 0,
        };
        let syn = build_tcp_frame(GW_MAC, GUEST_IP, 51234, GW_IP, 80, 1, 0, TCP_SYN, 65535, false, &[]);
        st.handle_tx_frame(&syn);
        assert!(st.tcp.is_empty(), "router port TCP SYN must not open a NAT flow");
        let rst = st.rx_frames.pop_front().expect("RST reply expected for refused router port");
        assert_ne!(rst[ETH_HLEN + 20 + 13] & TCP_RST, 0, "expected TCP RST flag");
    }

    #[test]
    fn split_horizon_dns_resolver_serves_udp_tcp_and_truncates_oversized_udp() {
        // Minimal valid DNS A query for `corp.internal` with RD=1, CD=1.
        let mut q = vec![
            0xab, 0xcd, // ID
            0x01, 0x10, // RD=1, CD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q.push(4);
        q.extend_from_slice(b"corp");
        q.push(8);
        q.extend_from_slice(b"internal");
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        // Unit-test EDNS0 vs classic 512-byte truncation & CD flag preservation directly.
        let mut mid_reply = q.clone();
        mid_reply[2] = 0x81;
        mid_reply[3] = 0x90; // RA=1, CD=1
        mid_reply.resize(600, 0x55);
        // Classic query (no OPT): 600 bytes > 512 -> truncated with TC=1 and CD=1 preserved.
        let trunc_classic = truncate_udp_dns_if_needed(&q, mid_reply.clone());
        assert_ne!(trunc_classic[2] & 0x02, 0, "classic UDP DNS >512B must set TC=1");
        assert_ne!(trunc_classic[3] & 0x10, 0, "truncated DNS reply must preserve CD=1");
        assert!(trunc_classic.len() <= 512);
        // EDNS0 query advertising 1232 bytes: 600 bytes passes unmodified, 1300 bytes truncates.
        let mut q_edns = q.clone();
        q_edns[11] = 1; // ARCOUNT=1
        q_edns.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // OPT 1232B
        assert_eq!(query_udp_payload_limit(&q_edns), 1232);
        assert_eq!(truncate_udp_dns_if_needed(&q_edns, mid_reply.clone()).len(), 600);
        let mut over_edns = mid_reply.clone();
        over_edns.resize(1300, 0x66);
        let trunc_edns = truncate_udp_dns_if_needed(&q_edns, over_edns);
        assert_ne!(trunc_edns[2] & 0x02, 0, "EDNS0 reply > advertised size must set TC=1");

        // Resolver returns a normal answer for ID 0xabcd, and a >1472-byte answer for ID 0x1234.
        let saw_allow_loopback = Arc::new(AtomicBool::new(true));
        let saw_skip_53 = Arc::new(AtomicBool::new(true));
        let saw_clone = Arc::clone(&saw_allow_loopback);
        let skip_clone = Arc::clone(&saw_skip_53);
        let resolver = DnsResolver(Arc::new(move |query: &[u8], allow_lb: bool, skip_53: bool| {
            saw_clone.store(allow_lb, Ordering::Relaxed);
            skip_clone.store(skip_53, Ordering::Relaxed);
            let mut r = query.to_vec();
            r[2] = 0x81;
            r[3] = 0x80 | (query[3] & 0x10);
            if query[0..2] == [0x12, 0x34] {
                r.resize(MAX_UDP_PAYLOAD + 200, 0x42);
            } else {
                r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 99, 0, 1]);
            }
            Some(r)
        }));

        // Start with host_loopback = false to verify allow_loopback_dns() policy
        // is propagated to the resolver callback.
        let (nat, vm) = SocketNat::start_with_dns("aa:bb:cc:dd:ee:21", false, None, Some(resolver)).unwrap();
        let timeout = libc::timeval { tv_sec: 5, tv_usec: 0 };
        unsafe {
            libc::setsockopt(
                vm.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&timeout as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let mut buf = [0u8; 2048];

        // 0. Open 8 fully Established idle TCP DNS connections (> DNS_WORKERS=4),
        //    plus send a partial 1-byte TCP DNS frame on one of them: none may
        //    tie up a DNS worker or block UDP DNS.
        for port in 53100..53108u16 {
            let syn = build_tcp_frame(GW_MAC, GUEST_IP, port, GW_IP, 53, 10, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
            assert_eq!(unsafe { libc::send(vm.as_raw_fd(), syn.as_ptr().cast(), syn.len(), 0) }, syn.len() as isize);
            let n = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            let sa = &buf[ETH_HLEN + 20..n as usize];
            assert_eq!(sa[13] & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
            let isn = u32::from_be_bytes(sa[4..8].try_into().unwrap());
            if port == 53100 {
                let partial = build_tcp_frame(GW_MAC, GUEST_IP, port, GW_IP, 53, 11, isn.wrapping_add(1), TCP_ACK | TCP_PSH, TCP_RECV_WIN, false, &[0x00]);
                assert_eq!(unsafe { libc::send(vm.as_raw_fd(), partial.as_ptr().cast(), partial.len(), 0) }, partial.len() as isize);
                let _ = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) }; // pure ACK
            } else {
                let ack = build_tcp_frame(GW_MAC, GUEST_IP, port, GW_IP, 53, 11, isn.wrapping_add(1), TCP_ACK, TCP_RECV_WIN, false, &[]);
                assert_eq!(unsafe { libc::send(vm.as_raw_fd(), ack.as_ptr().cast(), ack.len(), 0) }, ack.len() as isize);
            }
        }

        // 1. UDP split-horizon DNS query to GW_IP:53 still resolves immediately,
        //    and receives allow_loopback == false (matching host_loopback=false).
        let udp_req = build_udp_frame(GW_MAC, GUEST_IP, 53001, GW_IP, 53, &q);
        assert_eq!(unsafe { libc::send(vm.as_raw_fd(), udp_req.as_ptr().cast(), udp_req.len(), 0) }, udp_req.len() as isize);
        let n = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > (ETH_HLEN + 20 + 8 + 12) as isize);
        assert!(!saw_allow_loopback.load(Ordering::Relaxed), "host_loopback=false must pass allow_host_loopback=false");
        assert!(!saw_skip_53.load(Ordering::Relaxed), "skip_loopback_53 must remain separate from host_loopback");
        let dns_reply = &buf[ETH_HLEN + 20 + 8..n as usize];
        assert_eq!(&dns_reply[0..2], &[0xab, 0xcd]);
        assert_eq!(&dns_reply[dns_reply.len() - 4..], &[10, 99, 0, 1]);

        // Verify idle/partial Established TCP DNS connections expire after TCP_DNS_IDLE_TIMEOUT.
        {
            let mut g = nat.host.state();
            assert_eq!(g.tcp.len(), 8, "all 8 idle TCP DNS flows should be established");
            assert_eq!(next_poll_timeout_ms(&g), 1000);
            g.reap_tcp_flows(Instant::now() + TCP_DNS_IDLE_TIMEOUT + Duration::from_secs(1));
            assert!(g.tcp.is_empty(), "idle TCP DNS flows must expire after TCP_DNS_IDLE_TIMEOUT");
            g.rx_frames.clear();
        }

        // 2. Oversized UDP DNS reply (> MAX_UDP_PAYLOAD) is truncated with TC=1 & CD=1.
        let mut big_q = q.clone();
        big_q[0..2].copy_from_slice(&[0x12, 0x34]);
        let udp_big = build_udp_frame(GW_MAC, GUEST_IP, 53002, GW_IP, 53, &big_q);
        assert_eq!(unsafe { libc::send(vm.as_raw_fd(), udp_big.as_ptr().cast(), udp_big.len(), 0) }, udp_big.len() as isize);
        let n = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let trunc = &buf[ETH_HLEN + 20 + 8..n as usize];
        assert_eq!(&trunc[0..2], &[0x12, 0x34]);
        assert_ne!(trunc[2] & 0x02, 0, "oversized UDP DNS reply must set TC=1");
        assert_ne!(trunc[3] & 0x10, 0, "oversized UDP DNS reply must preserve CD=1");
        assert!(trunc.len() <= 512);

        // 3. TCP DNS to GW_IP:53 carries the full >1472-byte reply non-blockingly.
        let syn = build_tcp_frame(GW_MAC, GUEST_IP, 53003, GW_IP, 53, 100, 0, TCP_SYN, TCP_RECV_WIN, false, &[]);
        assert_eq!(unsafe { libc::send(vm.as_raw_fd(), syn.as_ptr().cast(), syn.len(), 0) }, syn.len() as isize);
        let n = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        let syn_ack = &buf[ETH_HLEN + 20..n as usize];
        assert_eq!(syn_ack[13] & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        let host_isn = u32::from_be_bytes(syn_ack[4..8].try_into().unwrap());
        let mut tcp_dns_req = Vec::with_capacity(2 + big_q.len());
        tcp_dns_req.extend_from_slice(&(big_q.len() as u16).to_be_bytes());
        tcp_dns_req.extend_from_slice(&big_q);
        let psh = build_tcp_frame(
            GW_MAC,
            GUEST_IP,
            53003,
            GW_IP,
            53,
            101,
            host_isn.wrapping_add(1),
            TCP_ACK | TCP_PSH,
            TCP_RECV_WIN,
            false,
            &tcp_dns_req,
        );
        assert_eq!(unsafe { libc::send(vm.as_raw_fd(), psh.as_ptr().cast(), psh.len(), 0) }, psh.len() as isize);
        let mut tcp_reply = Vec::new();
        let expected_total = 2 + MAX_UDP_PAYLOAD + 200;
        let deadline = Instant::now() + Duration::from_secs(5);
        while tcp_reply.len() < expected_total {
            assert!(Instant::now() < deadline, "timed out reading TCP DNS reply (got {})", tcp_reply.len());
            let n = unsafe { libc::recv(vm.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            assert!(n > 0);
            let t = &buf[ETH_HLEN + 20..n as usize];
            let doff = ((t[12] >> 4) as usize) * 4;
            let data = &t[doff..];
            if !data.is_empty() {
                tcp_reply.extend_from_slice(data);
                let host_next = u32::from_be_bytes(t[4..8].try_into().unwrap()).wrapping_add(data.len() as u32);
                let ack = build_tcp_frame(
                    GW_MAC,
                    GUEST_IP,
                    53003,
                    GW_IP,
                    53,
                    101 + tcp_dns_req.len() as u32,
                    host_next,
                    TCP_ACK,
                    TCP_RECV_WIN,
                    false,
                    &[],
                );
                let _ = unsafe { libc::send(vm.as_raw_fd(), ack.as_ptr().cast(), ack.len(), 0) };
            }
        }
        assert_eq!(u16::from_be_bytes([tcp_reply[0], tcp_reply[1]]) as usize, MAX_UDP_PAYLOAD + 200);
        assert_eq!(&tcp_reply[2..4], &[0x12, 0x34]);
        drop(nat);
    }

    #[test]
    fn tcp_negotiates_rfc7323_window_scaling_and_sends_zero_window_persist_probes() {
        let srv = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x22];
        let mut st = NetState {
            guest_mac: mac,
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1000,
            reset_gen: 0,
        };

        // 1. Guest SYN with WScale=7 -> SYN+ACK advertises WScale=TCP_OUR_WSCALE (2)
        //    with unscaled window, and post-SYN ACK scales guest_win > 64 KiB.
        let syn_ws = build_tcp_frame_opts(
            GW_MAC,
            GUEST_IP,
            54001,
            GW_IP,
            port,
            50,
            0,
            TCP_SYN,
            TCP_RECV_WIN,
            true,
            Some(7),
            &[],
        );
        st.handle_tx_frame(&syn_ws);
        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 54001, remote_ip: GW_IP, remote_port: port };
        {
            let flow = st.tcp.get(&key).expect("TCP flow created");
            assert_eq!(flow.guest_wscale, 7);
            assert_eq!(flow.host_wscale, TCP_OUR_WSCALE);
        }
        // Drive non-blocking connect completion explicitly if connect returned EINPROGRESS.
        let sa = match st.rx_frames.pop_front() {
            Some(frame) => frame,
            None => {
                let fd = st.tcp.get(&key).unwrap().fd.as_ref().unwrap().as_raw_fd();
                let mut pfd = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
                let rc = unsafe { libc::poll(&mut pfd, 1, 2000) };
                assert!(rc > 0 && (pfd.revents & libc::POLLOUT) != 0, "loopback connect must complete");
                let mut out = Vec::new();
                let mut buf = vec![0u8; 2048];
                let (produced, drop_it) = process_tcp_poll_event(
                    mac,
                    key,
                    st.tcp.get_mut(&key).unwrap(),
                    pfd.revents,
                    Instant::now(),
                    &mut buf,
                    &mut out,
                );
                assert!(produced && !drop_it, "async connect must emit SYN+ACK");
                out.into_iter().next().expect("SYN+ACK frame").0
            }
        };
        let t = &sa[ETH_HLEN + 20..];
        let doff = ((t[12] >> 4) as usize) * 4;
        assert_eq!(doff, 28, "SYN+ACK must include MSS + NOP + WScale options");
        assert_eq!(&t[24..28], &[1, 3, 3, TCP_OUR_WSCALE]);
        let isn = u32::from_be_bytes(t[4..8].try_into().unwrap());
        // Guest ACKs SYN+ACK with raw window 2000 -> scaled 2000 << 7 = 256,000 (> 64 KiB).
        let ack = build_tcp_frame(
            GW_MAC,
            GUEST_IP,
            54001,
            GW_IP,
            port,
            51,
            isn.wrapping_add(1),
            TCP_ACK,
            2000,
            false,
            &[],
        );
        st.handle_tx_frame(&ack);
        assert_eq!(st.tcp.get(&key).unwrap().guest_win, 2000 << 7);

        // 2. Guest advertises zero window -> persist probe emitted after TCP_PERSIST_INTERVAL.
        let zw_ack = build_tcp_frame(
            GW_MAC,
            GUEST_IP,
            54001,
            GW_IP,
            port,
            51,
            isn.wrapping_add(1),
            TCP_ACK,
            0,
            false,
            &[],
        );
        st.handle_tx_frame(&zw_ack);
        let f = st.tcp.get(&key).unwrap();
        assert_eq!(f.guest_win, 0);
        assert!(f.zero_win_since.is_some());
        assert_eq!(next_poll_timeout_ms(&st), 50);

        let future = Instant::now() + TCP_PERSIST_INTERVAL + Duration::from_millis(10);
        retransmit_tcp_frames(&mut st, future);
        let probe = st.rx_frames.pop_front().expect("zero-window persist probe");
        let pt = &probe[ETH_HLEN + 20..];
        assert_eq!(u32::from_be_bytes(pt[4..8].try_into().unwrap()), isn, "probe seq must be host_seq - 1");
        assert_eq!(pt[13], TCP_ACK);

        // Reaping after TCP_ZERO_WIN_TIMEOUT resets the permanently stalled flow.
        let stale = Instant::now() + TCP_ZERO_WIN_TIMEOUT + Duration::from_secs(1);
        st.reap_tcp_flows(stale);
        assert!(!st.tcp.contains_key(&key), "stalled zero-window flow must be reaped");

        // 3. Guest SYN WITHOUT WScale option -> host_wscale=0, guest_wscale=0, 24-byte SYN+ACK.
        let syn_no_ws = build_tcp_frame(GW_MAC, GUEST_IP, 54002, GW_IP, port, 60, 0, TCP_SYN, 4096, true, &[]);
        st.handle_tx_frame(&syn_no_ws);
        let key2 = FlowKey { guest_ip: GUEST_IP, guest_port: 54002, remote_ip: GW_IP, remote_port: port };
        let f2 = st.tcp.get(&key2).expect("unscaled flow created");
        assert_eq!(f2.guest_wscale, 0);
        assert_eq!(f2.host_wscale, 0);
        drop(srv);
    }

    #[test]
    fn ipv4_fragment_table_reassembles_out_of_order_udp_and_rejects_overlaps() {
        let mut frags = FragTable::default();
        let now = Instant::now();
        let key = FragKey { src_ip: GUEST_IP, dst_ip: [1, 1, 1, 1], ip_id: 0x1234, proto: IPPROTO_UDP };

        // Out-of-order 2-fragment UDP packet (16 bytes total: 8-byte frag 0 + 8-byte frag 1).
        assert!(frags.insert(key, 20, 8, false, b"SECOND8!", now).is_none());
        let full = frags.insert(key, 20, 0, true, b"FIRST_8_", now).expect("reassembled 16 bytes");
        assert_eq!(&full, b"FIRST_8_SECOND8!");
        assert!(frags.entries.is_empty());
        assert_eq!(frags.total_bytes, 0);

        // RFC 791 maximum payload boundary: 65535 - 20 = 65515 is valid; 65516 is rejected,
        // and with a 24-byte first header (IP options), 65512 is rejected (> 65535 - 24).
        let key_max = FragKey { ip_id: 0x2222, ..key };
        assert!(frags.insert(key_max, 20, 65_512, false, b"123", now).is_none()); // ends at 65515 (ok)
        assert_eq!(frags.entries.len(), 1);
        assert!(frags.insert(key_max, 24, 0, true, b"12345678", now).is_none()); // first_ihl=24 makes 65515 > 65511 -> dropped
        assert!(frags.entries.is_empty());
        assert!(frags.insert(key_max, 20, 65_512, false, b"1234", now).is_none()); // 65516 > 65515 -> rejected
        assert!(frags.entries.is_empty());

        // Overlapping fragment is dropped cleanly and frees its entry.
        let key2 = FragKey { ip_id: 0x5678, ..key };
        assert!(frags.insert(key2, 20, 0, true, b"AAAAAAAA", now).is_none());
        assert!(frags.insert(key2, 20, 4, false, b"BBBBBBBB", now).is_none());
        assert!(frags.entries.is_empty());
        assert_eq!(frags.total_bytes, 0);

        // Expired incomplete fragment is reaped after FRAG_TIMEOUT.
        let key3 = FragKey { ip_id: 0x9999, ..key };
        assert!(frags.insert(key3, 20, 0, true, b"PARTIAL!", now).is_none());
        assert_eq!(frags.entries.len(), 1);
        frags.reap(now + FRAG_TIMEOUT + Duration::from_secs(1));
        assert!(frags.entries.is_empty());
        assert_eq!(frags.total_bytes, 0);

        // Corrupted IPv4 header checksum is rejected before touching FragTable.
        let mut st = NetState {
            guest_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x23],
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1000,
            reset_gen: 0,
        };
        let mut bad_frag = build_eth_ipv4(GW_MAC, GUEST_IP, [1, 1, 1, 1], IPPROTO_UDP, b"12345678");
        // Set MF=1 without recomputing checksum -> invalid IPv4 header checksum.
        bad_frag[ETH_HLEN + 6] |= 0x20;
        st.handle_tx_frame(&bad_frag);
        assert!(st.frags.entries.is_empty(), "fragment with bad IPv4 header checksum must be dropped");
    }

    #[test]
    fn tcp_honors_peer_mss_and_icmp_frag_needed_and_parallel_rx_backpressure() {
        use std::io::Write;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(&vec![0xABu8; 8192]);
            let _ = s.flush();
            let _ = sent_tx.send(());
            thread::sleep(Duration::from_millis(500));
        });

        let mut st = NetState {
            guest_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x33],
            host_loopback: true,
            router_port: None,
            dns_pool: None,
            frags: FragTable::default(),
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 5000,
            reset_gen: 0,
        };

        // 1. SYN advertising MSS = 1410 (e.g. k3s flannel VXLAN pod MTU 1450)
        //    must store mss = 1410 and never emit >1410-byte TCP payloads.
        let mut syn_opts = [0u8; 8];
        syn_opts[0] = 2; // MSS
        syn_opts[1] = 4;
        syn_opts[2..4].copy_from_slice(&1410u16.to_be_bytes());
        syn_opts[4] = 1; // NOP
        syn_opts[5] = 3; // WScale
        syn_opts[6] = 3;
        syn_opts[7] = 4;
        let mut tcp = vec![0u8; 20 + syn_opts.len()];
        tcp[0..2].copy_from_slice(&55100u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&port.to_be_bytes());
        tcp[4..8].copy_from_slice(&1000u32.to_be_bytes());
        tcp[12] = ((tcp.len() / 4) as u8) << 4;
        tcp[13] = TCP_SYN;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[20..].copy_from_slice(&syn_opts);
        let csum = transport_checksum(GUEST_IP, GW_IP, IPPROTO_TCP, &tcp);
        tcp[16..18].copy_from_slice(&csum.to_be_bytes());
        let syn_frame = build_eth_ipv4(GW_MAC, GUEST_IP, GW_IP, IPPROTO_TCP, &tcp);
        st.handle_tx_frame(&syn_frame);

        let key = FlowKey { guest_ip: GUEST_IP, guest_port: 55100, remote_ip: GW_IP, remote_port: port };
        assert_eq!(st.tcp.get(&key).unwrap().mss, 1410);

        // Complete connection if EINPROGRESS, ACK SYN+ACK, and read with a tight RX budget.
        let now = Instant::now();
        let mut pkt_buf = vec![0u8; 4096];
        let mut out_frames = Vec::new();
        {
            let f = st.tcp.get_mut(&key).unwrap();
            if f.state == TcpState::Connecting {
                let mut budget = 16;
                let _ = process_tcp_poll_event_budgeted(
                    st.guest_mac,
                    key,
                    f,
                    libc::POLLOUT,
                    now,
                    &mut pkt_buf,
                    &mut out_frames,
                    &mut budget,
                );
            }
            f.syn_ack_seq = None;
            f.host_ack_from_guest = f.host_seq;
        }
        sent_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        // Wait for the kernel loopback socket to report readable bytes.
        {
            let fd = st.tcp.get(&key).unwrap().fd.as_ref().unwrap().as_raw_fd();
            let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            assert!(unsafe { libc::poll(&mut pfd, 1, 1000) } > 0);
        }
        // Budget of 2 frames stops reading at 2 segments even though 8 KiB is ready.
        let mut budget = 2usize;
        let f = st.tcp.get_mut(&key).unwrap();
        let _ = process_tcp_poll_event_budgeted(
            st.guest_mac,
            key,
            f,
            libc::POLLIN,
            now,
            &mut pkt_buf,
            &mut out_frames,
            &mut budget,
        );
        assert_eq!(budget, 0, "TCP poll processing must honor shared rx_budget");
        let data_frames: Vec<&Vec<u8>> = out_frames.iter().filter(|(_, ctrl)| !ctrl).map(|(b, _)| b).collect();
        assert_eq!(data_frames.len(), 2, "must emit exactly 2 data segments within budget");
        for fr in &data_frames {
            let ihl = ((fr[ETH_HLEN] & 0x0f) as usize) * 4;
            let thl = ((fr[ETH_HLEN + ihl + 12] >> 4) as usize) * 4;
            let payload_len = fr.len() - ETH_HLEN - ihl - thl;
            assert!(payload_len <= 1410, "TCP payload {payload_len} exceeded negotiated MSS 1410");
        }

        // 2. ICMP Fragmentation Needed (Type 3, Code 4, MTU 1200) validates
        //    the embedded TCP seq (rejecting out-of-window spoofed seqs and
        //    below-576 MTUs) and lowers MSS to 1160 for an in-flight seq.
        let make_frag_needed = |mtu: u16, seq: u32| {
            let mut emb = vec![0u8; 28];
            emb[0] = 0x45;
            emb[9] = IPPROTO_TCP;
            emb[12..16].copy_from_slice(&GW_IP);
            emb[16..20].copy_from_slice(&GUEST_IP);
            emb[20..22].copy_from_slice(&port.to_be_bytes());
            emb[22..24].copy_from_slice(&55100u16.to_be_bytes());
            emb[24..28].copy_from_slice(&seq.to_be_bytes());
            let mut icmp = vec![0u8; 8 + emb.len()];
            icmp[0] = 3; // Dest Unreachable
            icmp[1] = 4; // Fragmentation Needed
            icmp[6..8].copy_from_slice(&mtu.to_be_bytes());
            icmp[8..].copy_from_slice(&emb);
            build_eth_ipv4(GW_MAC, GUEST_IP, GW_IP, IPPROTO_ICMP, &icmp)
        };
        let inflight_seq = st.tcp.get(&key).unwrap().host_ack_from_guest;
        // Out-of-window seq must be ignored.
        st.handle_tx_frame(&make_frag_needed(1200, inflight_seq.wrapping_add(1_000_000)));
        assert_eq!(st.tcp.get(&key).unwrap().mss, 1410);
        // Sub-576 MTU must be ignored.
        st.handle_tx_frame(&make_frag_needed(128, inflight_seq));
        assert_eq!(st.tcp.get(&key).unwrap().mss, 1410);
        // Valid in-flight seq and MTU 1200 lowers MSS to 1160.
        st.handle_tx_frame(&make_frag_needed(1200, inflight_seq));
        assert_eq!(st.tcp.get(&key).unwrap().mss, 1160);

        // 3. Receive-window updates (changed win) must NOT count as duplicate ACKs (RFC 5681).
        st.rx_frames.clear();
        let ack_num = st.tcp.get(&key).unwrap().host_ack_from_guest;
        let guest_seq = st.tcp.get(&key).unwrap().guest_rcv_nxt;
        for w in [60000u16, 62000, 64000, 65535] {
            let win_upd = build_tcp_frame(GW_MAC, GUEST_IP, 55100, GW_IP, port, guest_seq, ack_num, TCP_ACK, w, false, &[]);
            st.handle_tx_frame(&win_upd);
        }
        assert!(st.rx_frames.is_empty(), "window updates must not trigger fast retransmit");

        // 4. Three duplicate ACKs with unchanged window trigger immediate fast retransmit bounded by MSS 1160.
        for _ in 0..3 {
            let dup = build_tcp_frame(GW_MAC, GUEST_IP, 55100, GW_IP, port, guest_seq, ack_num, TCP_ACK, 65535, false, &[]);
            st.handle_tx_frame(&dup);
        }
        let fast = st.rx_frames.pop_front().expect("3 duplicate ACKs must trigger fast retransmit");
        let ihl = ((fast[ETH_HLEN] & 0x0f) as usize) * 4;
        let thl = ((fast[ETH_HLEN + ihl + 12] >> 4) as usize) * 4;
        assert_eq!(fast.len() - ETH_HLEN - ihl - thl, 1160, "fast retransmit must obey lowered MSS 1160");

        let _ = server.join();
    }
}
