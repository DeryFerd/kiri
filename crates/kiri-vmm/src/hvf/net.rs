//! Virtio-NET device (device ID 1) with a self-contained userspace Ethernet /
//! ARP / DHCP / ICMP / UDP / TCP NAT stack.
//!
//! Runs completely unprivileged on macOS (no root and no restricted
//! `com.apple.vm.networking` entitlement), answers DHCP in < 1 ms on
//! `192.168.64.2/24` (gateway `192.168.64.1`), and forwards TCP, UDP, DNS,
//! and ICMP echo traffic using standard macOS sockets.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VirtQueue, VirtioDevice, VirtioMmio};

const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_F_STATUS: u64 = 1 << 16;
const VIRTIO_NET_S_LINK_UP: u16 = 1;
const NET_HDR_LEN: usize = 12;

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
const TCP_MAX_INFLIGHT: usize = 128 * 1024;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const TCP_RETX_INTERVAL: Duration = Duration::from_millis(250);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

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

fn read_host_dns() -> Ipv4Addr {
    if let Ok(s) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in s.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver")
                && let Ok(ip) = rest.trim().parse::<Ipv4Addr>()
                && !ip.is_loopback()
            {
                return ip;
            }
        }
    }
    Ipv4Addr::new(1, 1, 1, 1)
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
    let hdr_len = if mss_opt { 24 } else { 20 };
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
    tcp.extend_from_slice(data);
    let csum = transport_checksum(src_ip, dst_ip, IPPROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    build_eth_ipv4(dst_mac, src_ip, dst_ip, IPPROTO_TCP, &tcp)
}

fn make_nonblock_sock(domain: libc::c_int, ty: libc::c_int, proto: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: standard POSIX socket creation.
    let fd = unsafe { libc::socket(domain, ty, proto) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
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

fn make_wake_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [r.as_raw_fd(), w.as_raw_fd()] {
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

struct TcpFlow {
    fd: OwnedFd,
    state: TcpState,
    /// Next sequence number we will send to the guest.
    host_seq: u32,
    /// Highest sequence number ACKed by the guest.
    host_ack_from_guest: u32,
    /// Next sequence number we expect from the guest.
    guest_rcv_nxt: u32,
    /// Guest's advertised receive window (scaled if negotiated).
    guest_win: usize,
    guest_wscale: u8,
    /// Bytes received from guest waiting to be written to host socket.
    to_host: VecDeque<u8>,
    /// Unacknowledged bytes sent to guest (starts at `host_ack_from_guest`).
    unacked: VecDeque<u8>,
    guest_fin: bool,
    host_fin_seq: Option<u32>,
    last_tx: Instant,
    last_active: Instant,
}

struct UdpFlow {
    fd: OwnedFd,
    /// Destination IP to spoof as source when replying (e.g. `GW_IP` for DNS).
    reply_src_ip: [u8; 4],
    reply_src_port: u16,
    last_active: Instant,
}

struct IcmpFlow {
    fd: OwnedFd,
    guest_ip: [u8; 4],
    remote_ip: [u8; 4],
    guest_id: u16,
    last_active: Instant,
}

struct NetState {
    guest_mac: [u8; 6],
    rx_frames: VecDeque<Vec<u8>>,
    tcp: HashMap<FlowKey, TcpFlow>,
    udp: HashMap<FlowKey, UdpFlow>,
    icmp: Vec<IcmpFlow>,
    isn_counter: u32,
}

impl NetState {
    fn push_rx(&mut self, frame: Vec<u8>) {
        if self.rx_frames.len() < 1024 {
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
        self.push_rx(reply);
    }

    fn handle_ipv4(&mut self, pkt: &[u8]) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > pkt.len() {
            return;
        }
        let proto = pkt[9];
        let src_ip: [u8; 4] = pkt[12..16].try_into().unwrap();
        let dst_ip: [u8; 4] = pkt[16..20].try_into().unwrap();
        let body = &pkt[ihl..total_len];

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
        self.push_rx(frame);
    }

    fn handle_udp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], udp: &[u8]) {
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

        // Redirect DNS to gateway 192.168.64.1:53 -> macOS host upstream DNS.
        let real_dst_ip = if dst_ip == GW_IP && dst_port == 53 {
            read_host_dns().octets()
        } else if dst_ip == GW_IP {
            [127, 0, 0, 1]
        } else {
            dst_ip
        };

        let key = FlowKey { guest_ip: src_ip, guest_port: src_port, remote_ip: real_dst_ip, remote_port: dst_port };
        let now = Instant::now();
        let fd = if let Some(flow) = self.udp.get_mut(&key) {
            flow.last_active = now;
            flow.fd.as_raw_fd()
        } else {
            if self.udp.len() >= 256 {
                return;
            }
            let Ok(sock) = make_nonblock_sock(libc::AF_INET, libc::SOCK_DGRAM, 0) else { return };
            let raw = sock.as_raw_fd();
            self.udp.insert(
                key,
                UdpFlow { fd: sock, reply_src_ip: dst_ip, reply_src_port: dst_port, last_active: now },
            );
            raw
        };

        let sa = libc::sockaddr_in {
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: dst_port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(real_dst_ip) },
            sin_zero: [0; 8],
        };
        // SAFETY: valid UDP socket, payload buffer, and sockaddr_in.
        unsafe {
            let _ = libc::sendto(
                fd,
                payload.as_ptr().cast(),
                payload.len(),
                0,
                (&sa as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
        }
    }

    fn handle_icmp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], icmp: &[u8]) {
        if icmp.len() < 8 || icmp[0] != 8 || icmp[1] != 0 {
            return; // Echo Request only
        }
        if dst_ip == GW_IP {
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
            // New outbound TCP connection.
            let mut wscale = 0u8;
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
                if kind == 3 && olen == 3 {
                    wscale = tcp[oi + 2].min(14);
                }
                oi += olen;
            }

            let target_ip = if dst_ip == GW_IP { [127, 0, 0, 1] } else { dst_ip };
            let sock = match make_nonblock_sock(libc::AF_INET, libc::SOCK_STREAM, 0) {
                Ok(s) => s,
                Err(_) => {
                    self.push_rx(build_tcp_frame(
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
            }
            let sa = libc::sockaddr_in {
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: dst_port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(target_ip) },
                sin_zero: [0; 8],
            };
            let rc = unsafe {
                libc::connect(
                    sock.as_raw_fd(),
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            let connected_now = rc == 0;
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EINPROGRESS) {
                    self.push_rx(build_tcp_frame(
                        self.guest_mac, dst_ip, dst_port, src_ip, src_port, 0, seq.wrapping_add(1), TCP_RST | TCP_ACK, 0, false, &[],
                    ));
                    return;
                }
            }

            let isn = self.next_isn();
            let now = Instant::now();
            // We do not advertise WScale in SYN+ACK, so the guest's raw window applies directly.
            let _ = wscale;
            let mut flow = TcpFlow {
                fd: sock,
                state: if connected_now { TcpState::Established } else { TcpState::Connecting },
                host_seq: if connected_now { isn.wrapping_add(1) } else { isn },
                host_ack_from_guest: if connected_now { isn.wrapping_add(1) } else { isn },
                guest_rcv_nxt: seq.wrapping_add(1),
                guest_win: (win as usize).max(TCP_MSS),
                guest_wscale: 0,
                to_host: VecDeque::new(),
                unacked: VecDeque::new(),
                guest_fin: false,
                host_fin_seq: None,
                last_tx: now,
                last_active: now,
            };
            if connected_now {
                let f = build_tcp_frame(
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
                    &[],
                );
                flow.last_tx = now;
                self.push_rx(f);
            }
            self.tcp.insert(key, flow);
            return;
        }

        let Some(flow) = self.tcp.get_mut(&key) else {
            if flags & TCP_ACK != 0 {
                self.push_rx(build_tcp_frame(
                    self.guest_mac, dst_ip, dst_port, src_ip, src_port, ack, 0, TCP_RST, 0, false, &[],
                ));
            }
            return;
        };
        flow.last_active = Instant::now();

        if flags & TCP_ACK != 0 {
            flow.guest_win = (win as usize) << flow.guest_wscale;
            let acked = ack.wrapping_sub(flow.host_ack_from_guest) as i32;
            if acked > 0 {
                let mut rem = acked as usize;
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
                    if flow.guest_fin {
                        flow.state = TcpState::Closed;
                    }
                }
            }
        }

        let mut need_ack = false;
        if !payload.is_empty() {
            if seq == flow.guest_rcv_nxt {
                flow.to_host.extend(payload);
                flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(payload.len() as u32);
                need_ack = true;
                let _ = drain_tcp_to_host(flow);
            } else {
                // Out-of-order or retransmit: ACK our current expected seq.
                need_ack = true;
            }
        }

        if flags & TCP_FIN != 0 && seq.wrapping_add(payload.len() as u32) == flow.guest_rcv_nxt {
            flow.guest_fin = true;
            flow.guest_rcv_nxt = flow.guest_rcv_nxt.wrapping_add(1);
            need_ack = true;
            if flow.to_host.is_empty() {
                unsafe {
                    let _ = libc::shutdown(flow.fd.as_raw_fd(), libc::SHUT_WR);
                }
            }
        }

        let closed = flow.state == TcpState::Closed;
        let ack_frame = if need_ack {
            let rx_win = (TCP_RECV_WIN as usize).saturating_sub(flow.to_host.len()).min(TCP_RECV_WIN as usize) as u16;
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
        if let Some(f) = ack_frame {
            self.push_rx(f);
        }

        if closed {
            self.tcp.remove(&key);
        }
    }
}

fn drain_tcp_to_host(flow: &mut TcpFlow) -> bool {
    let fd = flow.fd.as_raw_fd();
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
    }
    false
}

pub struct NetHost {
    state: Arc<Mutex<NetState>>,
    wake_w: OwnedFd,
    stop: Arc<AtomicBool>,
}

impl NetHost {
    pub fn new(guest_mac: [u8; 6]) -> io::Result<(Arc<Self>, OwnedFd)> {
        let (wake_r, wake_w) = make_wake_pipe()?;
        let host = Arc::new(Self {
            state: Arc::new(Mutex::new(NetState {
                guest_mac,
                rx_frames: VecDeque::new(),
                tcp: HashMap::new(),
                udp: HashMap::new(),
                icmp: Vec::new(),
                isn_counter: 0x1000_0000,
            })),
            wake_w,
            stop: Arc::new(AtomicBool::new(false)),
        });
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
        self.wake();
    }
}

pub struct VirtioNet {
    mac: [u8; 6],
    host: Arc<NetHost>,
}

impl VirtioNet {
    pub fn new(mac: [u8; 6], host: Arc<NetHost>) -> Self {
        Self { mac, host }
    }
}

impl VirtioDevice for VirtioNet {
    fn device_id(&self) -> u32 {
        1
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS
    }

    fn num_queues(&self) -> usize {
        // 0 = rx, 1 = tx
        2
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let mut cfg = [0u8; 8];
        cfg[0..6].copy_from_slice(&self.mac);
        cfg[6..8].copy_from_slice(&VIRTIO_NET_S_LINK_UP.to_le_bytes());
        let off = offset as usize;
        let mut val = 0u64;
        for i in 0..size.min(8) {
            if let Some(&b) = cfg.get(off + i) {
                val |= (b as u64) << (i * 8);
            }
        }
        val
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        let mut signaled = false;
        match queue_idx {
            // Queue 0: RX (host -> guest)
            0 => {
                loop {
                    let frame = {
                        let mut g = self.host.state.lock().unwrap_or_else(|e| e.into_inner());
                        g.rx_frames.pop_front()
                    };
                    let Some(frame) = frame else { break };
                    let Some(head) = q.pop_avail(mem) else {
                        let mut g = self.host.state.lock().unwrap_or_else(|e| e.into_inner());
                        g.rx_frames.push_front(frame);
                        break;
                    };
                    let chain = q.collect_chain(mem, head);
                    let mut buf = Vec::with_capacity(NET_HDR_LEN + frame.len());
                    buf.extend_from_slice(&[0u8; NET_HDR_LEN]);
                    buf.extend_from_slice(&frame);

                    let mut off = 0usize;
                    for d in chain {
                        if off >= buf.len() {
                            break;
                        }
                        let cap = (d.len as usize).min(buf.len() - off);
                        if mem.write_bytes(d.addr, &buf[off..off + cap]).is_ok() {
                            off += cap;
                        }
                    }
                    q.push_used(mem, head, off as u32);
                    signaled = true;
                }
            }
            // Queue 1: TX (guest -> host)
            1 => {
                let mut had_tx = false;
                while let Some(head) = q.pop_avail(mem) {
                    let chain = q.collect_chain(mem, head);
                    let mut raw = Vec::new();
                    for d in chain {
                        let len = d.len as usize;
                        if len > 0 {
                            let start = raw.len();
                            raw.resize(start + len, 0);
                            if mem.read_bytes(d.addr, &mut raw[start..]).is_err() {
                                raw.truncate(start);
                            }
                        }
                    }
                    q.push_used(mem, head, 0);
                    signaled = true;
                    if raw.len() > NET_HDR_LEN {
                        let mut g = self.host.state.lock().unwrap_or_else(|e| e.into_inner());
                        g.handle_tx_frame(&raw[NET_HDR_LEN..]);
                        had_tx = true;
                    }
                }
                if had_tx {
                    self.host.wake();
                }
            }
            _ => {}
        }
        signaled
    }
}

enum PollTag {
    Tcp(FlowKey),
    Udp(FlowKey),
    Icmp(usize),
}

pub fn spawn_net_worker(
    host: Arc<NetHost>,
    wake_r: OwnedFd,
    net_mmio: Arc<Mutex<VirtioMmio<VirtioNet>>>,
) -> io::Result<JoinHandle<()>> {
    thread::Builder::new().name("kiri-net-io".into()).spawn(move || {
        let mut pollfds: Vec<libc::pollfd> = Vec::new();
        let mut tags: Vec<PollTag> = Vec::new();
        let mut pkt_buf = vec![0u8; 65536];

        while !host.stop.load(Ordering::Acquire) {
            pollfds.clear();
            tags.clear();
            pollfds.push(libc::pollfd { fd: wake_r.as_raw_fd(), events: libc::POLLIN, revents: 0 });

            let mut need_deliver = false;
            {
                let mut g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                let guest_mac = g.guest_mac;

                // Retransmit unacked TCP bytes if guest missed an RX packet.
                let mut retx_frames = Vec::new();
                for (&k, f) in &mut g.tcp {
                    if !f.unacked.is_empty() && now.duration_since(f.last_tx) >= TCP_RETX_INTERVAL {
                        let mut chunk = Vec::with_capacity(TCP_MSS.min(f.unacked.len()));
                        for &b in f.unacked.iter().take(TCP_MSS) {
                            chunk.push(b);
                        }
                        retx_frames.push(build_tcp_frame(
                            guest_mac,
                            k.remote_ip,
                            k.remote_port,
                            k.guest_ip,
                            k.guest_port,
                            f.host_ack_from_guest,
                            f.guest_rcv_nxt,
                            TCP_ACK | TCP_PSH,
                            TCP_RECV_WIN,
                            false,
                            &chunk,
                        ));
                        f.last_tx = now;
                    }
                }
                for frame in retx_frames {
                    g.push_rx(frame);
                }

                // Expire idle UDP / ICMP / closed TCP flows.
                g.udp.retain(|_, f| now.duration_since(f.last_active) < UDP_IDLE_TIMEOUT);
                g.icmp.retain(|f| now.duration_since(f.last_active) < Duration::from_secs(15));
                g.tcp.retain(|_, f| f.state != TcpState::Closed && now.duration_since(f.last_active) < TCP_IDLE_TIMEOUT);

                if !g.rx_frames.is_empty() {
                    need_deliver = true;
                }

                for (&k, f) in &g.tcp {
                    let mut ev = 0i16;
                    match f.state {
                        TcpState::Connecting => ev |= libc::POLLOUT,
                        TcpState::Established => {
                            let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
                            if f.unacked.len() < max_send && g.rx_frames.len() < 512 {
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
                        pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: ev, revents: 0 });
                        tags.push(PollTag::Tcp(k));
                    }
                }
                for (&k, f) in &g.udp {
                    pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                    tags.push(PollTag::Udp(k));
                }
                for (idx, f) in g.icmp.iter().enumerate() {
                    pollfds.push(libc::pollfd { fd: f.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                    tags.push(PollTag::Icmp(idx));
                }
            }

            if need_deliver {
                let mut m = net_mmio.lock().unwrap_or_else(|e| e.into_inner());
                m.try_deliver_rx();
            }

            let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 50) };
            if rc <= 0 {
                continue;
            }
            if pollfds[0].revents & libc::POLLIN != 0 {
                let mut drain = [0u8; 64];
                while unsafe { libc::read(wake_r.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) } > 0 {}
            }

            let mut produced = false;
            {
                let mut g = host.state.lock().unwrap_or_else(|e| e.into_inner());
                let guest_mac = g.guest_mac;
                let now = Instant::now();
                let mut new_frames: Vec<Vec<u8>> = Vec::new();
                let mut drop_tcp: Vec<FlowKey> = Vec::new();
                let mut done_icmp: Vec<usize> = Vec::new();

                for (i, tag) in tags.iter().enumerate() {
                    let rev = pollfds[i + 1].revents;
                    if rev == 0 {
                        continue;
                    }
                    match *tag {
                        PollTag::Tcp(k) => {
                            let Some(f) = g.tcp.get_mut(&k) else { continue };
                            let fd: RawFd = f.fd.as_raw_fd();
                            f.last_active = now;

                            if f.state == TcpState::Connecting {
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
                                    f.host_ack_from_guest = f.host_seq;
                                    f.state = TcpState::Established;
                                    f.last_tx = now;
                                    new_frames.push(build_tcp_frame(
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
                                        &[],
                                    ));
                                    produced = true;
                                } else {
                                    new_frames.push(build_tcp_frame(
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
                                    drop_tcp.push(k);
                                    produced = true;
                                }
                                continue;
                            }

                            if rev & libc::POLLOUT != 0 && !f.to_host.is_empty() && drain_tcp_to_host(f) {
                                new_frames.push(build_tcp_frame(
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
                                drop_tcp.push(k);
                                produced = true;
                                continue;
                            }

                            if f.state == TcpState::Established && rev & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                                for _ in 0..16 {
                                    let max_send = f.guest_win.min(TCP_MAX_INFLIGHT);
                                    let room = max_send.saturating_sub(f.unacked.len()).min(TCP_MSS);
                                    if room == 0 {
                                        break;
                                    }
                                    let n = unsafe { libc::read(fd, pkt_buf.as_mut_ptr().cast(), room) };
                                    if n > 0 {
                                        let n = n as usize;
                                        let seq = f.host_seq;
                                        f.host_seq = seq.wrapping_add(n as u32);
                                        f.unacked.extend(&pkt_buf[..n]);
                                        f.last_tx = now;
                                        new_frames.push(build_tcp_frame(
                                            guest_mac,
                                            k.remote_ip,
                                            k.remote_port,
                                            k.guest_ip,
                                            k.guest_port,
                                            seq,
                                            f.guest_rcv_nxt,
                                            TCP_ACK | TCP_PSH,
                                            TCP_RECV_WIN,
                                            false,
                                            &pkt_buf[..n],
                                        ));
                                        produced = true;
                                    } else if n == 0 {
                                        let seq = f.host_seq;
                                        f.host_fin_seq = Some(seq);
                                        f.host_seq = seq.wrapping_add(1);
                                        f.state = TcpState::FinSent;
                                        f.last_tx = now;
                                        new_frames.push(build_tcp_frame(
                                            guest_mac,
                                            k.remote_ip,
                                            k.remote_port,
                                            k.guest_ip,
                                            k.guest_port,
                                            seq,
                                            f.guest_rcv_nxt,
                                            TCP_FIN | TCP_ACK,
                                            TCP_RECV_WIN,
                                            false,
                                            &[],
                                        ));
                                        produced = true;
                                        break;
                                    } else {
                                        let err = io::Error::last_os_error();
                                        if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                                            new_frames.push(build_tcp_frame(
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
                                            drop_tcp.push(k);
                                            produced = true;
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        PollTag::Udp(k) => {
                            let Some(f) = g.udp.get_mut(&k) else { continue };
                            f.last_active = now;
                            loop {
                                let n = unsafe { libc::recv(f.fd.as_raw_fd(), pkt_buf.as_mut_ptr().cast(), 1472, 0) };
                                if n > 0 {
                                    new_frames.push(build_udp_frame(
                                        guest_mac,
                                        f.reply_src_ip,
                                        f.reply_src_port,
                                        k.guest_ip,
                                        k.guest_port,
                                        &pkt_buf[..n as usize],
                                    ));
                                    produced = true;
                                } else {
                                    break;
                                }
                            }
                        }
                        PollTag::Icmp(idx) => {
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
                                if icmp_slice.len() >= 8 {
                                    let mut reply = icmp_slice.to_vec();
                                    reply[4..6].copy_from_slice(&f.guest_id.to_be_bytes());
                                    reply[2] = 0;
                                    reply[3] = 0;
                                    let csum = ip_checksum(&reply);
                                    reply[2..4].copy_from_slice(&csum.to_be_bytes());
                                    new_frames.push(build_eth_ipv4(
                                        guest_mac,
                                        f.remote_ip,
                                        f.guest_ip,
                                        IPPROTO_ICMP,
                                        &reply,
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
                for frame in new_frames {
                    g.push_rx(frame);
                }
            }

            if produced {
                let mut m = net_mmio.lock().unwrap_or_else(|e| e.into_inner());
                m.try_deliver_rx();
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mac_and_answers_arp_and_dhcp() {
        let mac = parse_mac("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(parse_mac("bad").is_err());

        let mut st = NetState {
            guest_mac: mac,
            rx_frames: VecDeque::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            icmp: Vec::new(),
            isn_counter: 1,
        };

        // ARP request for GW_IP -> expects ARP reply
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
        st.handle_tx_frame(&arp);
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
}
