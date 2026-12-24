//! `ADD <url>` for the native builder: the GET BuildKit's HTTP source makes
//! (source/http/source.go), from the engine, as buildkitd makes it from its
//! own network.
//!
//! One request, no retry (BuildKit v0.33.1 has none); redirects followed,
//! at most 10, as Go's client does; the body as the server sent it, never
//! decoded (no `Accept-Encoding` is sent, so there is nothing to undo);
//! proxies from the environment, as Go's default transport takes them. The
//! core does the rest: the status rule, the checksum, the file's name, mode
//! and time.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::time::Duration;

use ureq::unversioned::resolver::ResolvedSocketAddrs;
use ureq::unversioned::transport::{ConnectionDetails, NextTimeout};

use crate::forge_rpc::{CANCELED, Cancel, Error, HttpReply};

/// Engine-side bounds of a request, whatever the core asks.
#[derive(Clone, Copy)]
struct Bounds {
    global: Option<Duration>,
    per_read: Option<Duration>,
}

/// The most redirects a build's fetch follows, as Go's client does.
const MAX_REDIRECTS: u32 = 10;

/// An agent for one request of a build: its connections are made by
/// [`Tcp`], so the build's cancel ends a connect, and closes a connection
/// at once (`while_not_cancelled` shuts it down; dropped, it is reset).
fn agent_with(policy: &Policy, url: &str, bounds: Bounds, cancel: &Cancel) -> ureq::Agent {
    use ureq::unversioned::transport::{Connector as _, RustlsConnector};
    let mut cfg = ureq::Agent::config_builder()
        // Any status is the core's to judge (`invalid response status N`).
        .http_status_as_error(false)
        // Redirects are followed by hand in `fetch`, so each hop is checked
        // against the destination policy before anything is dialled. A URL's
        // own password is sent again only where its user is kept (a relative
        // Location), as Go's client does under BuildKit.
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_global(bounds.global)
        .timeout_per_read(bounds.per_read)
        .user_agent(concat!("kiri/", env!("CARGO_PKG_VERSION")))
        .tls_config(kiri_image::tls_config(&kiri_image::roots::trusted()));
    let parsed = url.parse::<ureq::http::Uri>().ok();
    if parsed.as_ref().and_then(host_name_addr).is_some() {
        cfg = cfg.proxy(None);
    } else if let Some(p) = kiri_image::configured_proxy_for_url(url) {
        let p = p.filter(|proxy| parsed.as_ref().is_none_or(|u| !proxy.is_no_proxy(u)));
        cfg = cfg.proxy(p);
    } else if let Some(u) = parsed.as_ref()
        && ureq::Proxy::try_from_env().is_some_and(|p| p.is_no_proxy(u))
    {
        cfg = cfg.proxy(None);
    } else if let Some(proxy) = kiri_image::registry::env_socks_proxy_remote_dns() {
        // Defer SOCKS5 DNS to the guarded connector, as for SOCKS5h.
        cfg = cfg.proxy(Some(proxy));
    }
    let config = cfg.build();
    // ureq's own chain (a CONNECT or SOCKS5 proxy, TCP, TLS), with the TCP step ours.
    let connector = ()
        .chain(GuardedConnectProxy { cancel: cancel.clone(), policy: policy.clone() })
        .chain(Socks5 { cancel: cancel.clone(), policy: policy.clone() })
        .chain(Tcp { cancel: cancel.clone() })
        .chain(RustlsConnector::default());
    ureq::Agent::with_parts(config, connector, policy.clone())
}

fn canceled() -> io::Error {
    io::Error::other(CANCELED)
}

fn dial_addrs(
    details: &ureq::unversioned::transport::ConnectionDetails,
    addrs: &ureq::unversioned::resolver::ResolvedSocketAddrs,
    timeout: ureq::unversioned::transport::NextTimeout,
    cancel: &Cancel,
) -> Result<Conn, ureq::Error> {
    let start = std::time::Instant::now();
    let total = timeout.not_zero().map(|d| *d);
    // ureq's own share of the connect time between a name's addresses:
    // 1, 1/2, 1/4... of it, each at least 10 ms, so a first address that
    // never answers leaves time for the next.
    let n = addrs.len() as i32;
    let total_weight = 2.0 * (1.0 - 0.5_f64.powi(n));
    let mut weight = 1.0_f64;
    let mut last = None;
    for addr in addrs {
        let deadline = total.map(|t| std::time::Instant::now() + t.mul_f64(weight / total_weight).max(Duration::from_millis(10)));
        weight /= 2.0;
        match connect(addr, deadline, cancel) {
            Ok(stream) => {
                if details.config.no_delay() {
                    stream.set_nodelay(true)?;
                }
                let stream = std::sync::Arc::new(Abortable(stream));
                let handle: std::sync::Weak<dyn ureq::unversioned::transport::ShutdownHandle> = std::sync::Arc::downgrade(&stream) as _;
                (details.register_shutdown)(handle)?;
                let buffers = ureq::unversioned::transport::LazyBuffers::new(details.config.input_buffer_size(), details.config.output_buffer_size());
                return Ok(Conn { stream, buffers, cancel: cancel.clone(), read: None, write: None });
            }
            Err(e) if cancel.is_cancelled() => return Err(e.into()),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                if total.is_some_and(|t| start.elapsed() >= t) {
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                last = Some(ureq::Error::Timeout(timeout.reason));
            }
            // Refused or unreachable: the next address, as ureq does.
            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable | io::ErrorKind::AddrNotAvailable) => last = Some(e.into()),
            Err(e) => return Err(e.into()),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::ConnectionRefused, "Connection refused").into()))
}

fn remaining_timeout(details: &ureq::unversioned::transport::ConnectionDetails) -> Result<ureq::unversioned::transport::NextTimeout, ureq::Error> {
    use ureq::unversioned::transport::time;
    let mut t = details.timeout;
    if !t.after.is_not_happening() {
        if let (time::Instant::Exact(start), time::Instant::Exact(now)) = (details.now, (details.current_time)()) {
            let elapsed = now.saturating_duration_since(start);
            t.after = (*t.after).saturating_sub(elapsed).into();
        }
        if t.after.is_zero() {
            return Err(ureq::Error::Timeout(t.reason));
        }
    }
    Ok(t)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

/// A tunneled transport over an HTTP/HTTPS CONNECT proxy. Reports
/// `is_tls() == false` so `RustlsConnector` still layers target TLS using
/// `details.uri`'s original hostname for SNI and certificate verification
/// even when the proxy connection itself used TLS.
#[derive(Debug)]
struct TunnelTransport(Box<dyn ureq::unversioned::transport::Transport>);

impl ureq::unversioned::transport::Transport for TunnelTransport {
    fn buffers(&mut self) -> &mut dyn ureq::unversioned::transport::Buffers {
        self.0.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: ureq::unversioned::transport::NextTimeout) -> Result<(), ureq::Error> {
        self.0.transmit_output(amount, timeout)
    }

    fn await_input(&mut self, timeout: ureq::unversioned::transport::NextTimeout) -> Result<bool, ureq::Error> {
        self.0.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }

    fn is_tls(&self) -> bool {
        false
    }
}

/// HTTP/HTTPS CONNECT proxy connector for build destinations.
/// CONNECT uses the checked target while the original URI still supplies
/// Host, SNI and the name for certificate verification.
#[derive(Debug)]
struct GuardedConnectProxy {
    cancel: Cancel,
    policy: Policy,
}

impl<In: ureq::unversioned::transport::Transport> ureq::unversioned::transport::Connector<In> for GuardedConnectProxy {
    type Out = ureq::unversioned::transport::Either<In, Box<dyn ureq::unversioned::transport::Transport>>;

    fn connect(&self, details: &ureq::unversioned::transport::ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        use ureq::unversioned::transport::Either;
        if let Some(t) = chained {
            return Ok(Some(Either::A(t)));
        }
        let Some(proxy) = details.config.proxy() else {
            return Ok(None);
        };
        if !matches!(proxy.protocol(), ureq::ProxyProtocol::Http | ureq::ProxyProtocol::Https) {
            return Ok(None);
        }
        if proxy.is_no_proxy(details.uri) {
            return Ok(None);
        }
        let tunnel = try_proxy_targets(&self.policy, details, &self.cancel, |target| {
            let proxy_addrs = details.resolver.resolve(proxy.uri(), details.config, remaining_timeout(details)?)?;
            let conn = dial_proxy(details, &proxy_addrs, target, remaining_timeout(details)?, &self.cancel)?;
            let authority = match target {
                Some(addr) => addr.to_string(),
                None => format!("{}:{}", details.uri.host().ok_or(ureq::Error::HostNotFound)?, target_port(details.uri)),
            };
            Self::tunnel(details, proxy, proxy_addrs, conn, &authority)
        })?;
        Ok(Some(Either::B(Box::new(tunnel))))
    }
}

impl GuardedConnectProxy {
    fn tunnel(
        details: &ConnectionDetails,
        proxy: &ureq::Proxy,
        proxy_addrs: ResolvedSocketAddrs,
        conn: Conn,
        target_host_port: &str,
    ) -> Result<TunnelTransport, ureq::Error> {
        use ureq::unversioned::transport::{Connector as _, RustlsConnector, Transport, TransportAdapter};
        let mut transport: Box<dyn Transport> = Box::new(conn);
        if proxy.protocol() == ureq::ProxyProtocol::Https {
            let proxy_details = ConnectionDetails {
                uri: proxy.uri(),
                addrs: proxy_addrs,
                config: details.config,
                request_level: details.request_level,
                resolver: details.resolver,
                now: details.now,
                timeout: details.timeout,
                current_time: details.current_time.clone(),
                run_connector: details.run_connector.clone(),
                register_shutdown: details.register_shutdown.clone(),
            };
            let tls_conn = RustlsConnector::default().connect(&proxy_details, Some(transport))?;
            transport = match tls_conn {
                Some(t) => Box::new(t),
                None => return Err(ureq::Error::ConnectProxyFailed("TLS connector skipped HTTPS proxy".to_owned())),
            };
        }
        let mut w = TransportAdapter::new(transport, details.current_time.clone());
        w.set_timeout(remaining_timeout(details)?);
        let mut req = format!(
            "CONNECT {target_host_port} HTTP/1.1\r\nHost: {target_host_port}\r\nUser-Agent: kiri/{}\r\nProxy-Connection: Keep-Alive\r\n",
            env!("CARGO_PKG_VERSION")
        );
        if proxy.username().is_some() || proxy.password().is_some() {
            let user = proxy.username().unwrap_or_default();
            let pass = proxy.password().unwrap_or_default();
            let creds = base64_encode(format!("{user}:{pass}").as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        w.write_all(req.as_bytes())?;
        w.flush()?;

        let mut transport = w.into_inner();
        let used = loop {
            let made_progress = transport.maybe_await_input(remaining_timeout(details)?)?;
            let input = transport.buffers().input();
            if let Some(pos) = input.windows(4).position(|win| win == b"\r\n\r\n") {
                let head = std::str::from_utf8(&input[..pos])
                    .map_err(|_| ureq::Error::ConnectProxyFailed("proxy response is not UTF-8".to_owned()))?;
                let status_line = head.split("\r\n").next().unwrap_or_default();
                let mut parts = status_line.split_whitespace();
                let version = parts.next().unwrap_or_default();
                let code = parts.next().unwrap_or_default();
                if !version.starts_with("HTTP/1.") || code != "200" {
                    return Err(ureq::Error::ConnectProxyFailed(format!("proxy server responded {status_line}")));
                }
                break pos + 4;
            }
            if input.len() > 16 * 1024 {
                return Err(ureq::Error::ConnectProxyFailed("proxy response headers too large".to_owned()));
            }
            if !made_progress {
                return Err(ureq::Error::ConnectProxyFailed("proxy server did not respond".to_owned()));
            }
        };
        transport.buffers().input_consume(used);
        Ok(TunnelTransport(transport))
    }
}

#[derive(Debug)]
struct Socks5 {
    cancel: Cancel,
    policy: Policy,
}

impl<In: ureq::unversioned::transport::Transport> ureq::unversioned::transport::Connector<In> for Socks5 {
    type Out = ureq::unversioned::transport::Either<In, Conn>;

    fn connect(&self, details: &ureq::unversioned::transport::ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        if chained.is_none() && let Some(proxy) = details.config.proxy()
            && matches!(proxy.protocol(), ureq::ProxyProtocol::Socks5 | ureq::ProxyProtocol::Socks5h)
            && !proxy.is_no_proxy(details.uri)
        {
            return try_proxy_targets(&self.policy, details, &self.cancel, |target| {
                kiri_image::socks5_connect_target_with(details, None, target, |addrs, timeout| {
                    dial_proxy(details, addrs, target, timeout, &self.cancel)
                })
            });
        }
        kiri_image::socks5_connect_with(details, chained, |addrs, timeout| dial_addrs(details, addrs, timeout, &self.cancel))
    }
}

/// The TCP step of a build's request: a connect the build's cancel ends
/// (looked at every 50 ms while the server has not answered the SYN), and
/// a connection that is reset, never left half open, when the build is
/// cancelled.
#[derive(Debug)]
struct Tcp {
    cancel: Cancel,
}

impl<In: ureq::unversioned::transport::Transport> ureq::unversioned::transport::Connector<In> for Tcp {
    type Out = ureq::unversioned::transport::Either<In, Conn>;

    fn connect(&self, details: &ureq::unversioned::transport::ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        use ureq::unversioned::transport::Either;
        if let Some(t) = chained {
            return Ok(Some(Either::A(t)));
        }
        Ok(Some(Either::B(dial_addrs(details, &details.addrs, details.timeout, &self.cancel)?)))
    }
}

/// A connect to `addr` that ends at `deadline` (TimedOut) or when `cancel`
/// is set (`context canceled`), the socket then closed.
fn connect(addr: &std::net::SocketAddr, deadline: Option<std::time::Instant>, cancel: &Cancel) -> io::Result<std::net::TcpStream> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    if cancel.is_cancelled() {
        return Err(canceled());
    }
    let family = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    #[cfg(target_os = "linux")]
    let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    #[cfg(not(target_os = "linux"))]
    let kind = libc::SOCK_STREAM;
    // SAFETY: a new socket; its descriptor is owned below.
    let fd = unsafe { libc::socket(family, kind, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a socket just made and owned by nothing else.
    let stream = std::net::TcpStream::from(unsafe { OwnedFd::from_raw_fd(fd) });
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: flags of a descriptor this function owns.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        stream.set_nonblocking(true)?;
        // No SIGPIPE from a write to a reset connection (Linux has
        // MSG_NOSIGNAL in std's writes; the Mac needs the socket option).
        let on: libc::c_int = 1;
        // SAFETY: an int option of a socket this function owns.
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, (&raw const on).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t) };
    }
    let (sa, len) = sockaddr(addr);
    // SAFETY: `sa` holds a sockaddr of `len` bytes for this family.
    if unsafe { libc::connect(fd, (&raw const sa).cast(), len) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(libc::EINPROGRESS) && e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
        loop {
            if cancel.is_cancelled() {
                return Err(canceled());
            }
            let mut wait = 50;
            if let Some(d) = deadline {
                let left = d.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                wait = wait.min(left.as_millis().max(1) as libc::c_int);
            }
            let mut p = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
            // SAFETY: one valid pollfd for a descriptor this function owns.
            let n = unsafe { libc::poll(&mut p, 1, wait) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n > 0 {
                break;
            }
        }
        if let Some(e) = stream.take_error()? {
            return Err(e);
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// `addr` as the C socket API takes it.
fn sockaddr(addr: &std::net::SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is a valid value.
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        std::net::SocketAddr::V4(a) => {
            // SAFETY: sockaddr_storage is large and aligned enough for any sockaddr.
            let sin = unsafe { &mut *(&raw mut ss).cast::<libc::sockaddr_in>() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) };
            #[cfg(not(target_os = "linux"))]
            {
                sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
            }
            std::mem::size_of::<libc::sockaddr_in>()
        }
        std::net::SocketAddr::V6(a) => {
            // SAFETY: as above.
            let sin6 = unsafe { &mut *(&raw mut ss).cast::<libc::sockaddr_in6>() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr = libc::in6_addr { s6_addr: a.ip().octets() };
            sin6.sin6_flowinfo = a.flowinfo();
            sin6.sin6_scope_id = a.scope_id();
            #[cfg(not(target_os = "linux"))]
            {
                sin6.sin6_len = std::mem::size_of::<libc::sockaddr_in6>() as u8;
            }
            std::mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (ss, len as libc::socklen_t)
}

/// A connection the build's cancel shuts down from another thread: reset
/// (no linger), so neither end is left half open waiting on the other.
#[derive(Debug)]
struct Abortable(std::net::TcpStream);

impl Abortable {
    fn reset_on_close(&self) {
        use std::os::fd::AsRawFd as _;
        let l = libc::linger { l_onoff: 1, l_linger: 0 };
        // SAFETY: a linger option of a socket this value owns.
        unsafe { libc::setsockopt(self.0.as_raw_fd(), libc::SOL_SOCKET, libc::SO_LINGER, (&raw const l).cast(), std::mem::size_of::<libc::linger>() as libc::socklen_t) };
    }
}

impl ureq::unversioned::transport::ShutdownHandle for Abortable {
    fn shutdown(&self) {
        self.reset_on_close();
        // Wakes a read or write blocked on it in the request's thread.
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

/// One connection of a build's request (ureq's TCP transport, on a
/// socket [`connect`] made).
#[derive(Debug)]
struct Conn {
    stream: std::sync::Arc<Abortable>,
    buffers: ureq::unversioned::transport::LazyBuffers,
    cancel: Cancel,
    /// The timeouts set on the socket, so each is set only when it changes.
    read: Option<Duration>,
    write: Option<Duration>,
}

/// The limit of one read or write: None for none; a spent one is ureq's
/// timeout error.
fn io_limit(t: &ureq::unversioned::transport::NextTimeout) -> Result<Option<Duration>, ureq::Error> {
    if !t.after.is_not_happening() && t.after.is_zero() {
        return Err(ureq::Error::Timeout(t.reason));
    }
    Ok(t.not_zero().map(|d| *d))
}

fn io_error(e: io::Error, reason: ureq::Timeout) -> ureq::Error {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ureq::Error::Timeout(reason),
        _ => e.into(),
    }
}

impl ureq::unversioned::transport::Transport for Conn {
    fn buffers(&mut self) -> &mut dyn ureq::unversioned::transport::Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: ureq::unversioned::transport::NextTimeout) -> Result<(), ureq::Error> {
        let t = timeout.for_write();
        let limit = io_limit(&t)?;
        if limit != self.write {
            self.stream.0.set_write_timeout(limit)?;
            self.write = limit;
        }
        let out = &ureq::unversioned::transport::Buffers::output(&mut self.buffers)[..amount];
        (&self.stream.0).write_all(out).map_err(|e| io_error(e, t.reason))
    }

    fn await_input(&mut self, timeout: ureq::unversioned::transport::NextTimeout) -> Result<bool, ureq::Error> {
        use std::io::Read as _;
        let t = timeout.for_read();
        let limit = io_limit(&t)?;
        if limit != self.read {
            self.stream.0.set_read_timeout(limit)?;
            self.read = limit;
        }
        let buf = ureq::unversioned::transport::Buffers::input_append_buf(&mut self.buffers);
        let n = loop {
            match (&self.stream.0).read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => break r,
            }
        }
        .map_err(|e| io_error(e, t.reason))?;
        ureq::unversioned::transport::Buffers::input_appended(&mut self.buffers, n);
        Ok(n > 0)
    }

    fn is_open(&mut self) -> bool {
        use std::io::Read as _;
        // Open: nothing to read and no end (as ureq's own transport probes).
        if self.stream.0.set_nonblocking(true).is_err() {
            return false;
        }
        let mut b = [0u8];
        let open = matches!((&self.stream.0).read(&mut b), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
        self.stream.0.set_nonblocking(false).is_ok() && open
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        // A cancelled build's connection is reset as it closes, however
        // its request ended.
        if self.cancel.is_cancelled() {
            self.stream.reset_on_close();
        }
    }
}

/// The names containers reach the Mac by (engine.rs writes them in every
/// container's /etc/hosts, the guest's DNS answers them for build steps).
const HOST_NAMES: [&str; 3] = ["host.docker.internal", "host.kiri.internal", "gateway.docker.internal"];

/// Check destination names before DNS and every address returned locally.
/// Only the configured proxy transport is exempt from destination checks.
#[derive(Clone, Debug)]
pub(super) struct Policy {
    loopback: bool,
    // Linux (including WSL) can reach the live bridges directly. On macOS
    // those networks are in the guest and may overlap ordinary LAN addresses.
    bridges: Option<std::sync::Arc<super::engine::Engine>>,
    routes: fn(u16) -> bool,
}

impl Policy {
    pub(super) fn for_engine(engine: &std::sync::Arc<super::engine::Engine>) -> Self {
        Self {
            loopback: super::ports::host_loopback(),
            bridges: cfg!(target_os = "linux").then(|| engine.clone()),
            routes: super::domains::routes,
        }
    }

    fn refused_destination(&self, uri: &ureq::http::Uri) -> Option<String> {
        let host = uri.authority()?.host();
        let port = target_port(uri);
        let bare = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
        let literal = bare.split('%').next()?;
        let ip = if loopback_name(bare) {
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
        } else {
            literal.parse().ok().or_else(|| parse_legacy_ipv4(literal).map(Into::into))?
        };
        self.refusal(ip, port)
    }

    fn check_addr(&self, addr: &std::net::SocketAddr) -> Result<(), ureq::Error> {
        match self.refusal(addr.ip(), addr.port()) {
            Some(why) => Err(ureq::Error::Io(io::Error::new(io::ErrorKind::PermissionDenied, why))),
            None => Ok(()),
        }
    }

    fn refusal(&self, ip: std::net::IpAddr, port: u16) -> Option<String> {
        use std::net::IpAddr;
        let bridge = self.bridges.as_ref().is_some_and(|engine| {
            engine.lock_net().all_bridge_subnets().any(|(net, prefix)| match (net, ip) {
                (IpAddr::V4(net), IpAddr::V4(ip)) => super::network::in_subnet(ip.octets(), net.octets(), prefix),
                (IpAddr::V6(net), IpAddr::V6(ip)) => super::network::in_subnet6(ip.octets(), net.octets(), prefix),
                _ => false,
            })
        });
        let blocked = if bridge || port == 0 {
            true
        } else if ip.is_loopback() {
            !self.loopback || (self.routes)(port)
        } else {
            match ip {
                IpAddr::V4(v4) => v4.octets() == crate::hostrelay::WSL_HOST_ADDR || !super::ports::egress_target_allowed(v4, port),
                IpAddr::V6(v6) => {
                    // RFC 6052: a /48 skips the reserved octet at bit 64.
                    // The RFC 8215 allocation also contains /96 subprefixes.
                    let bytes = v6.octets();
                    let embedded = match v6.segments() {
                        [0x64, 0xff9b, 1, _, _, _, 0, 0] => Some([bytes[6], bytes[7], bytes[9], bytes[10]].into()),
                        [0x64, 0xff9b, 0, 0, 0, 0, ..] | [0x64, 0xff9b, 1, ..] => Some([bytes[12], bytes[13], bytes[14], bytes[15]].into()),
                        _ => v6.to_ipv4(),
                    };
                    if let Some(v4) = embedded {
                        return self.refusal(IpAddr::V4(v4), port);
                    }
                    v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local()
                        || v6.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254] // AWS IMDS
                }
            }
        };
        blocked.then(|| {
            let mode = if self.loopback { "" } else { " (KIRI_HOST_LOOPBACK is off)" };
            format!("refused build destination {}{mode}", std::net::SocketAddr::new(ip, port))
        })
    }
}

impl ureq::unversioned::resolver::Resolver for Policy {
    fn resolve(&self, uri: &ureq::http::Uri, config: &ureq::config::Config, timeout: ureq::unversioned::transport::NextTimeout) -> Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        // Only the exact proxy URI borrowed by the connector is trusted.
        // A build can supply a destination with the same spelling.
        let proxy = config.proxy().is_some_and(|p| std::ptr::eq(p.uri(), uri));
        if !proxy && let Some(why) = self.refused_destination(uri) {
            return Err(ureq::Error::Io(io::Error::new(io::ErrorKind::PermissionDenied, why)));
        }
        let addrs = if cfg!(target_os = "macos") && let Some(addr) = host_name_addr(uri) {
            let mut out = self.empty();
            out.push(addr);
            out
        } else {
            ureq::unversioned::resolver::DefaultResolver::default().resolve(uri, config, timeout)?
        };
        if !proxy {
            for addr in &addrs {
                self.check_addr(addr)?;
            }
        }
        Ok(addrs)
    }
}

/// Parses POSIX `inet_aton` legacy IPv4 forms (`127.1`, `127.0.1`,
/// `2130706433`, `0x7f000001`, `0177.0.0.1`) that proxies or OS resolvers
/// accept even though Rust's `IpAddr::parse` rejects them.
fn parse_legacy_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = [0u32; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            return None;
        }
        let v = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u32::from_str_radix(&part[1..], 8).ok()?
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u32>().ok()?
        };
        vals[i] = v;
    }
    let raw = match parts.len() {
        1 => vals[0],
        2 => {
            if vals[0] > 0xff || vals[1] > 0x00ff_ffff {
                return None;
            }
            (vals[0] << 24) | vals[1]
        }
        3 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
                return None;
            }
            (vals[0] << 24) | (vals[1] << 16) | vals[2]
        }
        4 => {
            if vals.iter().any(|&v| v > 0xff) {
                return None;
            }
            (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
        }
        _ => return None,
    };
    Some(std::net::Ipv4Addr::from(raw))
}

fn target_port(uri: &ureq::http::Uri) -> u16 {
    uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 })
}

/// Check the entire DNS answer before attempting any tunnel. A failed
/// CONNECT can try another family, but never fall back to a hostname once
/// we have addresses. No HTTP request has been sent at this point.
fn try_proxy_targets<T>(
    policy: &Policy,
    details: &ConnectionDetails,
    cancel: &Cancel,
    mut tunnel: impl FnMut(Option<SocketAddr>) -> Result<T, ureq::Error>,
) -> Result<T, ureq::Error> {
    let uri = details.uri;
    if let Some(why) = policy.refused_destination(uri) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, why).into());
    }
    let host = uri.host().unwrap_or_default();
    let addrs = match details.resolver.resolve(uri, details.config, remaining_timeout(details)?) {
        Ok(addrs) => addrs,
        Err(ureq::Error::HostNotFound) => details.resolver.empty(),
        // System getaddrinfo failures arrive as I/O errors. Policy refusals
        // and timeouts must never grant permission to ask a remote proxy.
        Err(ureq::Error::Io(e)) if e.kind() != io::ErrorKind::PermissionDenied && e.kind() != io::ErrorKind::TimedOut => details.resolver.empty(),
        Err(e) => return Err(e),
    };
    let Some((&last, earlier)) = addrs.split_last() else {
        if policy.loopback && !loopback_name(host) && crate::weburl::plain_name(host.strip_suffix('.').unwrap_or(host))
            && parse_legacy_ipv4(host).is_none() && target_port(uri) != 0
        {
            return tunnel(None);
        }
        let mode = if policy.loopback { "" } else { " while KIRI_HOST_LOOPBACK is off" };
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("cannot verify proxied destination {host}{mode}")).into());
    };
    for addr in &addrs {
        policy.check_addr(addr)?;
    }
    for &addr in earlier {
        match tunnel(Some(addr)) {
            Err(_) if !cancel.is_cancelled() => continue,
            result => return result,
        }
    }
    tunnel(Some(last))
}

/// Decide on remote DNS against the actual dial list, including for SOCKS
/// where the proxy is resolved inside the handshake helper.
fn dial_proxy(
    details: &ConnectionDetails,
    addrs: &ResolvedSocketAddrs,
    target: Option<SocketAddr>,
    timeout: NextTimeout,
    cancel: &Cancel,
) -> Result<Conn, ureq::Error> {
    if target.is_none() && (details.config.proxy().is_none_or(|p| loopback_name(p.host()))
        || addrs.iter().any(|a| a.ip().to_canonical().is_loopback() || a.ip().to_canonical().is_unspecified()))
    {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "cannot verify proxied destination through a local proxy").into());
    }
    dial_addrs(details, addrs, timeout, cancel)
}

/// Whether `host` (without brackets) is a name that reaches this computer's
/// own loopback: `localhost`, `*.localhost`, or the Mac's `HOST_NAMES`.
fn loopback_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost") || HOST_NAMES.iter().any(|n| h == *n)
}

/// 127.0.0.1 at the URL's port, for one of `HOST_NAMES`.
fn host_name_addr(uri: &ureq::http::Uri) -> Option<std::net::SocketAddr> {
    let a = uri.authority()?;
    if !HOST_NAMES.iter().any(|n| a.host().eq_ignore_ascii_case(n)) {
        return None;
    }
    let port = a.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
    Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
}

impl Policy {
    /// GET `url` for `ADD <url>` (a named URL context, a SOURCE_DATE_EPOCH
    /// source too); the body goes to `out` for a 2xx answer only. Bounded
    /// here whatever the core asks: at most `ADD_MAX_BODY` body bytes, the
    /// whole request within `ADD_MAX_TIME`, each read within `FETCH_MAX_READ`,
    /// and the build's cancel ending it, whatever the server does. The core
    /// adds the build's own, smaller bounds (`kiri_forge::fetch::Limits`).
    pub(super) fn get(&self, url: &str, out: &mut dyn Write, cancel: &Cancel) -> Result<HttpReply, Error> {
        fetch(self, url, out, ADD_MAX_BODY, Bounds { global: Some(ADD_MAX_TIME), per_read: Some(FETCH_MAX_READ) }, cancel)
    }

    /// GET `url` for a URL build context: as [`get`] (redirects followed, the
    /// same errors), with the build's bounds: at most `max` body bytes, the
    /// whole request within `total`, each read within `per_read`, and the
    /// build's cancel ending it. The body goes to `out` for a 2xx answer only.
    pub(super) fn get_bounded(&self, url: &str, out: &mut dyn Write, max: u64, total: Duration, per_read: Duration, cancel: &Cancel) -> Result<HttpReply, Error> {
        fetch(self, url, out, max.min(FETCH_MAX_BODY), Bounds { global: Some(total.min(FETCH_MAX_TIME)), per_read: Some(per_read.min(FETCH_MAX_READ)) }, cancel)
    }
}

#[cfg(test)]
fn test_policy() -> Policy {
    Policy { loopback: super::ports::host_loopback(), bridges: None, routes: super::domains::routes }
}

#[cfg(test)]
pub(super) fn get_bounded(url: &str, out: &mut dyn Write, max: u64, total: Duration, per_read: Duration, cancel: &Cancel) -> Result<HttpReply, Error> {
    test_policy().get_bounded(url, out, max, total, per_read, cancel)
}

/// One GET within `bounds`, at most `limit` body bytes, ended by `cancel`.
/// Redirects are followed here, one hop at a time, so every hop's
/// destination is checked before it is dialled.
fn fetch(policy: &Policy, url: &str, out: &mut dyn Write, limit: u64, bounds: Bounds, cancel: &Cancel) -> Result<HttpReply, Error> {
    // Go names the request in a transport error: `Get "url": ...`.
    let failed = |e: &dyn std::fmt::Display| Error::Io(io::Error::other(format!("Get {:?}: {e}", redact(url))));
    if cancel.is_cancelled() {
        return Err(Error::Io(canceled()));
    }
    let started = std::time::Instant::now();
    let mut current = url.to_owned();
    let got = (|| -> Result<HttpReply, Error> {
        for hop in 0..=MAX_REDIRECTS {
            let uri: ureq::http::Uri = current.parse().map_err(|e| failed(&e))?;
            if let Some(why) = policy.refused_destination(&uri) {
                return Err(Error::Io(io::Error::other(format!("Get {:?}: {why}", redact(&current)))));
            }
            // The whole fetch, redirects included, stays within `bounds.global`.
            let left = bounds.global.map(|g| g.saturating_sub(started.elapsed()));
            if left.is_some_and(|d| d.is_zero()) {
                return Err(failed(&"timeout: global"));
            }
            let hop_bounds = Bounds { global: left, per_read: bounds.per_read };
            let agent = agent_with(policy, &current, hop_bounds, cancel);
            enum HopOutcome {
                Redirect(String),
                Done(HttpReply),
            }
            let outcome = while_not_cancelled(&agent, cancel, || -> Result<HopOutcome, Error> {
                let mut resp = agent.get(current.as_str()).call().map_err(|e| failed(&e))?;
                let status = resp.status().as_u16();
                // 304 is a redirection code but names no other address (as ureq
                // treats it): any other 3xx sends the request to `Location`.
                if (300..400).contains(&status) && status != 304 {
                    let Some(location) = resp.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_owned) else {
                        return Err(failed(&"protocol: missing a location header"));
                    };
                    if hop == MAX_REDIRECTS {
                        return Err(failed(&"too many redirects"));
                    }
                    return Ok(HopOutcome::Redirect(redirect_url(&current, &location).map_err(|e| failed(&e))?));
                }
                let last_modified = resp.headers().get("last-modified").and_then(|v| v.to_str().ok()).map(str::to_owned);
                if (200..300).contains(&status) {
                    let mut w = Bounded { out: &mut *out, left: limit, limit, cancel };
                    io::copy(&mut resp.body_mut().with_config().limit(u64::MAX).reader(), &mut w).map_err(|e| failed(&e))?;
                }
                Ok(HopOutcome::Done(HttpReply { status, last_modified }))
            })?;
            match outcome {
                HopOutcome::Redirect(next) => current = next,
                HopOutcome::Done(reply) => return Ok(reply),
            }
        }
        unreachable!()
    })();
    if cancel.is_cancelled() {
        return Err(Error::Io(canceled()));
    }
    got
}

/// A redirect's `Location`, made absolute against `from` (RFC 3986 §5): an
/// absolute Location replaces the whole URL (so the URL's own user and
/// password are dropped, as Go's client does under BuildKit); a relative or
/// root-relative one keeps `from`'s scheme, host and user.
fn redirect_url(from: &str, location: &str) -> Result<String, String> {
    let base: ureq::http::Uri = from.parse().map_err(|_| format!("bad uri: {from}"))?;
    if has_scheme(location) {
        let loc = location.parse::<ureq::http::Uri>().map_err(|_| format!("location header is malformed: {location}"))?;
        if !loc.scheme_str().is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https"))
            || loc.authority().is_none()
        {
            return Err(format!("location header is malformed: {location}"));
        }
        return Ok(location.to_owned());
    }
    let scheme = base.scheme_str().unwrap_or("http");
    if location.starts_with("//") {
        let next = format!("{scheme}:{location}");
        let parsed = next.parse::<ureq::http::Uri>().map_err(|_| format!("location header is malformed: {location}"))?;
        if parsed.authority().is_none() {
            return Err(format!("location header is malformed: {location}"));
        }
        return Ok(next);
    }
    let base_path = base.path();
    let joined = if location.starts_with('/') {
        location.to_owned()
    } else if location.starts_with('?') {
        format!("{base_path}{location}")
    } else {
        let mut segments: Vec<&str> = base_path.split('/').collect();
        if segments.len() > 1 {
            segments.pop();
        }
        for segment in location.split('/') {
            match segment {
                "." => {}
                ".." => {
                    if segments.len() == 1 {
                        return Err(format!("location header is malformed: {location}"));
                    }
                    segments.pop();
                }
                s => segments.push(s),
            }
        }
        segments.join("/")
    };
    let authority = base.authority().map(|a| a.as_str()).unwrap_or_default();
    let next = format!("{scheme}://{authority}{joined}");
    next.parse::<ureq::http::Uri>().map_err(|_| format!("location header is malformed: {location}"))?;
    Ok(next)
}

/// Whether `s` starts with an RFC 3986 scheme (`name:`), so it names an
/// absolute URL rather than a relative reference.
fn has_scheme(s: &str) -> bool {
    s.find("://").is_some_and(|i| {
        let scheme = &s[..i];
        scheme.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    })
}

/// The most a URL context's download may be, whatever the core asks (its
/// own default is lower: `kiri_forge::fetch::Limits::response`).
const FETCH_MAX_BODY: u64 = 4 << 30;
/// The longest that download may take in all, and wait for one read (any
/// download's).
const FETCH_MAX_TIME: Duration = Duration::from_secs(30 * 60);
const FETCH_MAX_READ: Duration = Duration::from_secs(60);
/// The most any other download of a build may be, and take: BuildKit sets
/// no bound of its own; these only stop a server that never ends. The
/// body goes to the build's own folder, never memory.
const ADD_MAX_BODY: u64 = 64 << 30;
const ADD_MAX_TIME: Duration = Duration::from_secs(4 * 60 * 60);

/// A writer that stops at `limit` bytes and when `cancel` is set.
struct Bounded<'a> {
    out: &'a mut dyn Write,
    left: u64,
    limit: u64,
    cancel: &'a Cancel,
}

impl Write for Bounded<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.cancel.is_cancelled() {
            return Err(io::Error::other(CANCELED));
        }
        if b.len() as u64 > self.left {
            return Err(io::Error::other(format!("the answer is larger than the limit of {} bytes", self.limit)));
        }
        let n = self.out.write(b)?;
        self.left -= n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Runs `f` (one request on `agent`, its body read) while a watcher
/// looks at the build's cancel every 100 ms: a cancel shuts the agent's
/// connection down, so a server that says nothing holds the build no
/// longer than that, whatever the per-read limit.
fn while_not_cancelled<T>(agent: &ureq::Agent, cancel: &Cancel, f: impl FnOnce() -> T) -> T {
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        // Out of threads the request still runs; only a cancel takes longer.
        let watcher = std::thread::Builder::new().spawn_scoped(s, || {
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                if cancel.is_cancelled() {
                    agent.clone().shutdown();
                    return;
                }
                std::thread::park_timeout(Duration::from_millis(100));
            }
        });
        let r = f();
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(w) = watcher {
            w.thread().unpark();
        }
        r
    })
}

/// A password in the URL shown as `xxxxx`, as Go's `url.Redacted` does.
fn redact(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else { return url.to_owned() };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    match rest[..end].rsplit_once('@') {
        Some((user, host)) if user.contains(':') => {
            let u = user.split_once(':').map_or(user, |(u, _)| u);
            format!("{scheme}://{u}:xxxxx@{host}{}", &rest[end..])
        }
        _ => url.to_owned(),
    }
}

/// A server that never finishes an answer, for the tests of a build that
/// goes away while a fetch waits on it: it records how its connection
/// ended, so a test proves the engine closed it, without a clock.
#[cfg(test)]
pub(super) mod hostile {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// Where the answer stops.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Stall {
        /// After the client's first TLS bytes: no ServerHello ever.
        Tls,
        /// Half way through the status line and headers.
        Headers,
        /// After the headers and 10 of 100,000 body bytes.
        Body,
        /// A body with no end, one byte every 200 ms.
        Trickle,
    }

    /// How the stalled connection ended.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct End {
        pub at: Instant,
        /// The client's end is gone (reset), not half-closed: nothing of
        /// the connection is left on its side.
        pub reset: bool,
    }

    pub struct Server {
        pub port: u16,
        stalling: mpsc::Receiver<Instant>,
        ended: mpsc::Receiver<End>,
    }

    /// A guard against a hang only: the property is that the stall, which
    /// never ends on its own, ended at all.
    const GUARD: Duration = Duration::from_secs(30);

    impl Server {
        /// When the stalled connection reached its stall.
        pub fn stalling(&self) -> Instant {
            self.stalling.recv_timeout(GUARD).expect("the request never reached the stall")
        }

        /// How the stalled connection ended (None: it did not).
        pub fn ended(&self) -> Option<End> {
            self.ended.recv_timeout(GUARD).ok()
        }
    }

    /// Reads a request's head (and a body of Content-Length bytes).
    pub(super) fn read_request(c: &mut TcpStream) -> String {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match c.read(&mut b) {
                Ok(1) => head.push(b[0]),
                _ => break,
            }
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let len = text.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())).unwrap_or(0);
        let mut body = vec![0; len];
        let _ = c.read_exact(&mut body);
        text
    }

    /// Serves: the first `redirects` requests answer a 302 to the next
    /// hop (each on a connection of its own), the one after stalls.
    pub fn serve(stall: Stall, redirects: usize) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (stalled, stalling) = mpsc::channel();
        let (end, ended) = mpsc::channel();
        std::thread::spawn(move || {
            for hop in 0..redirects {
                let (mut c, _) = l.accept().unwrap();
                read_request(&mut c);
                let _ = c.write_all(format!("HTTP/1.1 302 Found\r\nLocation: /hop{}/r\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", hop + 1).as_bytes());
            }
            let (mut c, _) = l.accept().unwrap();
            if stall == Stall::Tls {
                let mut b = [0u8; 5];
                let _ = c.read_exact(&mut b);
            } else {
                read_request(&mut c);
            }
            let _ = match stall {
                Stall::Tls => Ok(()),
                Stall::Headers => c.write_all(b"HTTP/1.1 200 OK\r\nContent-"),
                Stall::Body => c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 100000\r\n\r\n0123456789"),
                Stall::Trickle => c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n1"),
            };
            let _ = stalled.send(Instant::now());
            c.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
            let mut last = Instant::now();
            let mut buf = [0u8; 4096];
            let started = Instant::now();
            // Until the client's end closes: a read that ends, or a write
            // the client's end refuses.
            let mut at = None;
            while started.elapsed() < GUARD {
                match c.read(&mut buf) {
                    Ok(0) => {
                        at = Some(Instant::now());
                        break;
                    }
                    Ok(_) => {}
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                    Err(_) => {
                        let _ = end.send(End { at: Instant::now(), reset: true });
                        return;
                    }
                }
                if stall == Stall::Trickle && last.elapsed() >= Duration::from_millis(200) {
                    last = Instant::now();
                    if c.write_all(b"1").is_err() {
                        let _ = end.send(End { at: Instant::now(), reset: true });
                        return;
                    }
                }
            }
            let Some(at) = at else { return };
            // Half-closed (the client's FIN): is its end gone too (it
            // reset: this end is closed), or does it linger, half open,
            // while this end waits in CLOSE-WAIT?
            let t = Instant::now();
            let mut reset = false;
            while t.elapsed() < Duration::from_secs(2) {
                if peer_gone(&c) {
                    reset = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = end.send(End { at, reset });
            // The server keeps its end until the test is over.
            std::thread::sleep(GUARD);
        });
        Server { port, stalling, ended }
    }

    /// The connection is closed at this end: the other end reset it (after
    /// a FIN only, it would wait in CLOSE-WAIT). Elsewhere than Linux the
    /// state is not read: taken as gone.
    #[cfg(target_os = "linux")]
    fn peer_gone(c: &TcpStream) -> bool {
        use std::os::fd::AsRawFd as _;
        // SAFETY: an all-zero tcp_info is a valid value.
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        // SAFETY: reads TCP_INFO of a socket this server holds into `info`.
        let r = unsafe { libc::getsockopt(c.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_INFO, (&raw mut info).cast(), &mut len) };
        // TCP_CLOSE is 7.
        r == 0 && info.tcpi_state == 7
    }

    #[cfg(not(target_os = "linux"))]
    fn peer_gone(_: &TcpStream) -> bool {
        true
    }

    /// A listener whose queue is full: a connect to it waits (the SYN is
    /// dropped) and never completes. Linux only (its backlog rule).
    #[cfg(target_os = "linux")]
    pub fn full_listener() -> (TcpListener, Vec<TcpStream>, u16) {
        use std::os::fd::AsRawFd as _;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        // SAFETY: listen again on a listening socket this test owns: only
        // its backlog changes.
        assert_eq!(unsafe { libc::listen(l.as_raw_fd(), 0) }, 0);
        let port = l.local_addr().unwrap().port();
        let addr = l.local_addr().unwrap();
        let mut held = Vec::new();
        // Fill the queue: a connect that does not complete says it is full.
        for _ in 0..16 {
            match TcpStream::connect_timeout(&addr, Duration::from_millis(300)) {
                Ok(s) => held.push(s),
                Err(_) => return (l, held, port),
            }
        }
        panic!("the listener's queue never filled");
    }

    /// The local sockets in SYN-SENT to `port` (Linux: /proc/net/tcp).
    #[cfg(target_os = "linux")]
    pub fn connecting(port: u16) -> usize {
        let t = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
        let want = format!(":{port:04X}");
        t.lines().skip(1).filter(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() > 3 && f[2].ends_with(&want) && f[3] == "02"
        }).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn get(url: &str, out: &mut dyn Write, cancel: &Cancel) -> Result<HttpReply, Error> {
        test_policy().get(url, out, cancel)
    }

    #[test]
    fn the_names_for_the_mac_are_its_loopback() {
        let at = |u: &str| host_name_addr(&u.parse().unwrap()).map(|a| a.to_string());
        assert_eq!(at("http://host.docker.internal:8999/x").as_deref(), Some("127.0.0.1:8999"));
        assert_eq!(at("https://Host.Kiri.Internal/x").as_deref(), Some("127.0.0.1:443"));
        assert_eq!(at("http://gateway.docker.internal/").as_deref(), Some("127.0.0.1:80"));
        assert_eq!(at("http://example.com:8999/x"), None);
        assert_eq!(at("http://host.docker.internal.example.com/x"), None);
    }

    #[test]
    fn passwords_are_redacted() {
        assert_eq!(redact("https://u:pw@h:1/x?y"), "https://u:xxxxx@h:1/x?y");
        assert_eq!(redact("https://u@h/x"), "https://u@h/x");
        assert_eq!(redact("http://h/a@b"), "http://h/a@b");
    }

    #[test]
    fn a_body_reaches_out_and_its_status_and_last_modified_come_back() {
        use std::io::{BufRead as _, BufReader};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            for (path_ok, answer) in [(true, "HTTP/1.1 200 OK\r\nConnection: close\r\nLast-Modified: Thu, 02 Jan 2020 03:04:05 GMT\r\nContent-Length: 5\r\n\r\nhello"), (true, "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 4\r\n\r\ngone")] {
                let (mut c, _) = l.accept().unwrap();
                let mut r = BufReader::new(c.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                assert_eq!(path_ok, line.starts_with("GET /f "), "{line}");
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                c.write_all(answer.as_bytes()).unwrap();
            }
        });
        let url = format!("http://127.0.0.1:{port}/f");
        let mut body = Vec::new();
        let r = get(&url, &mut body, &Default::default()).unwrap();
        assert_eq!((r.status, r.last_modified.as_deref(), body.as_slice()), (200, Some("Thu, 02 Jan 2020 03:04:05 GMT"), &b"hello"[..]));
        let mut body = Vec::new();
        assert_eq!(get(&url, &mut body, &Default::default()).unwrap().status, 404);
        assert!(body.is_empty());
        srv.join().unwrap();
    }

    /// Per request: the port, the request line, whether credentials came.
    type Seen = std::thread::JoinHandle<Vec<(u16, String, bool)>>;

    /// A server on two ports that redirects as asked and records, per
    /// request, the request line and whether credentials came with it.
    fn redirect_server(hops: usize, answer: impl Fn(&str, u16, u16) -> String + Send + 'static) -> (u16, u16, Seen) {
        use std::io::{BufRead as _, BufReader};
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (pa, pb) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        let h = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let t0 = std::time::Instant::now();
            while seen.len() < hops && t0.elapsed() < std::time::Duration::from_secs(10) {
                for (l, port) in [(&a, pa), (&b, pb)] {
                    let Ok((mut c, _)) = l.accept() else { continue };
                    c.set_nonblocking(false).unwrap();
                    let mut r = BufReader::new(c.try_clone().unwrap());
                    let mut line = String::new();
                    r.read_line(&mut line).unwrap();
                    let mut auth = false;
                    loop {
                        let mut h = String::new();
                        r.read_line(&mut h).unwrap();
                        auth |= h.to_ascii_lowercase().starts_with("authorization:");
                        if h == "\r\n" || h.is_empty() {
                            break;
                        }
                    }
                    let path = line.split(' ').nth(1).unwrap_or("").to_owned();
                    seen.push((port, path.clone(), auth));
                    c.write_all(answer(&path, pa, pb).as_bytes()).unwrap();
                }
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            seen
        });
        (pa, pb, h)
    }

    fn moved(to: &str) -> String {
        format!("HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n")
    }

    const OK: &str = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";

    /// `ADD http://user:pw@host/...` and redirects: which hop gets the
    /// credentials. As Go's client under BuildKit (client.go: the
    /// password is the URL's, and only a relative Location keeps the
    /// URL's user): a relative redirect keeps them, an absolute one drops
    /// them, even to the same origin; never another port or host.
    #[test]
    fn add_url_credentials_follow_a_redirect_only_to_the_same_scheme_host_and_port() {
        // /rel -> /end (relative), /abs -> http://127.0.0.1:A/end,
        // /port -> http://127.0.0.1:B/end, /host -> http://localhost:A/end.
        let (pa, pb, srv) = redirect_server(8, |path, pa, pb| match path {
            "/rel" => moved("/end"),
            "/abs" => moved(&format!("http://127.0.0.1:{pa}/end")),
            "/port" => moved(&format!("http://127.0.0.1:{pb}/end")),
            "/host" => moved(&format!("http://localhost:{pa}/end")),
            _ => OK.to_owned(),
        });
        let _ = pb;
        for p in ["rel", "abs", "port", "host"] {
            let mut out = Vec::new();
            let r = get(&format!("http://u:pw@127.0.0.1:{pa}/{p}"), &mut out, &Default::default()).unwrap();
            assert_eq!((r.status, out.as_slice()), (200, &b"ok"[..]), "{p}");
        }
        let seen = srv.join().unwrap();
        let hops: Vec<(bool, bool)> = seen.chunks(2).map(|c| (c[0].2, c[1].2)).collect();
        eprintln!("seen: {seen:?}");
        assert_eq!(hops, [(true, true), (true, false), (true, false), (true, false)], "{seen:?}");
    }

    /// The build's cancel is seen within a second while a server says
    /// nothing, whatever the per-read limit.
    #[test]
    fn the_cancel_is_seen_within_a_second_while_a_server_is_silent() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        // The server takes the request and says nothing (until the test
        // ends); the cancel comes once it has the request.
        let (accepted, on_accept) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (c, _) = l.accept().unwrap();
            let _ = accepted.send(());
            std::thread::sleep(Duration::from_secs(120));
            drop(c);
        });
        let cancel = Cancel::default();
        let c2 = cancel.clone();
        let cancelled_at = std::sync::Arc::new(std::sync::Mutex::new(None));
        let at2 = std::sync::Arc::clone(&cancelled_at);
        std::thread::spawn(move || {
            on_accept.recv().unwrap();
            *at2.lock().unwrap() = Some(std::time::Instant::now());
            c2.cancel()
        });
        let url = format!("http://127.0.0.1:{port}/x");
        let mut out = Vec::new();
        let limit = Duration::from_secs(60);
        let r = get_bounded(&url, &mut out, 1 << 20, limit, limit, &cancel);
        let after = cancelled_at.lock().unwrap().expect("cancelled").elapsed();
        // Ended by the cancel (BuildKit's error), not by a limit: a watcher
        // looks every 100 ms; a generous margin for a loaded machine, far
        // inside the 60 s per-read limit that would end it otherwise.
        assert_eq!(r.unwrap_err().to_string(), CANCELED);
        assert!(after < Duration::from_secs(10), "seen {after:?} after the cancel");
    }

    /// The engine's ways out for a build: `ADD <url>` and a URL context
    /// (and a remote Dockerfile, the same download).
    #[derive(Debug, Clone, Copy)]
    enum Route {
        AddUrl,
        UrlContext,
    }

    const ROUTES: [Route; 2] = [Route::AddUrl, Route::UrlContext];

    /// One request of `route` to `base` with limits far beyond the test (an
    /// hour; the engine's per-read cap of 60 s): only the cancel can end it
    /// early.
    fn fetch(route: Route, base: &str, cancel: &Cancel) -> Result<(), String> {
        let hour = Duration::from_secs(3600);
        let mut out = Vec::new();
        match route {
            Route::AddUrl => get(&format!("{base}/r/file"), &mut out, cancel).map(drop),
            Route::UrlContext => get_bounded(&format!("{base}/r/ctx.tar"), &mut out, 1 << 30, hour, hour, cancel).map(drop),
        }
        .map_err(|e| e.to_string())
    }

    /// The build goes away (its cancel) while `route` waits on a server
    /// stalled at `stall`, after `redirects` hops: the request ends with
    /// BuildKit's words, and the stalled connection is closed by the
    /// engine (the server sees it end, and the client's end gone, not
    /// left half open), within a second of the cancel.
    fn closes_on_cancel(route: Route, stall: hostile::Stall, redirects: usize) -> Result<(), String> {
        let s = hostile::serve(stall, redirects);
        let scheme = if stall == hostile::Stall::Tls { "https" } else { "http" };
        let base = format!("{scheme}://127.0.0.1:{}", s.port);
        let cancel = Cancel::default();
        let c2 = cancel.clone();
        let req = std::thread::spawn(move || fetch(route, &base, &c2));
        s.stalling();
        let cancelled = std::time::Instant::now();
        cancel.cancel();
        let end = s.ended();
        let what = format!("{route:?} stalled at {stall:?} after {redirects} redirects");
        let Some(end) = end else { return Err(format!("{what}: the connection was still open after the cancel")) };
        let after = end.at.saturating_duration_since(cancelled);
        eprintln!("{what}: closed {after:?} after the cancel, reset {}", end.reset);
        if !end.reset {
            return Err(format!("{what}: the engine's end of the connection was left half open"));
        }
        if after >= Duration::from_secs(1) {
            return Err(format!("{what}: closed {after:?} after the cancel"));
        }
        let r = req.join().unwrap();
        if r != Err(CANCELED.to_owned()) {
            return Err(format!("{what}: {r:?}"));
        }
        Ok(())
    }

    /// Every case run, then the failures named together.
    fn all(cases: impl IntoIterator<Item = Result<(), String>>) {
        let failed: Vec<String> = cases.into_iter().filter_map(Result::err).collect();
        assert!(failed.is_empty(), "{}", failed.join("\n"));
    }

    #[test]
    fn a_cancel_closes_a_connection_stalled_in_the_tls_handshake() {
        all(ROUTES.map(|r| closes_on_cancel(r, hostile::Stall::Tls, 0)));
    }

    #[test]
    fn a_cancel_closes_a_connection_stalled_in_the_headers() {
        all(ROUTES.map(|r| closes_on_cancel(r, hostile::Stall::Headers, 0)));
    }

    #[test]
    fn a_cancel_closes_a_connection_stalled_in_the_body() {
        all(ROUTES.map(|r| closes_on_cancel(r, hostile::Stall::Body, 0)));
    }

    #[test]
    fn a_cancel_closes_a_connection_that_trickles() {
        all(ROUTES.map(|r| closes_on_cancel(r, hostile::Stall::Trickle, 0)));
    }

    /// The stalled connection at the end of a chain of redirects.
    #[test]
    fn a_cancel_closes_a_connection_stalled_after_redirects() {
        all(ROUTES.into_iter().flat_map(|r| [closes_on_cancel(r, hostile::Stall::Body, 3), closes_on_cancel(r, hostile::Stall::Trickle, 2)]));
    }

    /// A server that never completes the connect (its queue full: the SYN
    /// is dropped): the cancel ends the connect, the request ends with
    /// BuildKit's words, and no connect is left pending; the connect
    /// limit (30 s) is far off.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_cancel_ends_a_connect_that_never_completes() {
        all(ROUTES.map(|route| -> Result<(), String> {
            let (_l, _held, port) = hostile::full_listener();
            assert_eq!(hostile::connecting(port), 0);
            let cancel = Cancel::default();
            let c2 = cancel.clone();
            let (done, ended) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = done.send(fetch(route, &format!("http://127.0.0.1:{port}"), &c2));
            });
            // The request's connect is pending once its SYN-SENT socket is.
            let t = std::time::Instant::now();
            while hostile::connecting(port) == 0 {
                assert!(t.elapsed() < Duration::from_secs(20), "{route:?}: no connect began");
                std::thread::sleep(Duration::from_millis(10));
            }
            let cancelled = std::time::Instant::now();
            cancel.cancel();
            // A guard only: the connect limit (30 s) would end it later.
            let r = ended.recv_timeout(Duration::from_secs(20)).map_err(|_| format!("{route:?}: the connect did not end on the cancel"))?;
            let after = cancelled.elapsed();
            eprintln!("{route:?}: the connect ended {after:?} after the cancel: {r:?}");
            if r != Err(CANCELED.to_owned()) {
                return Err(format!("{route:?}: {r:?}"));
            }
            if hostile::connecting(port) != 0 {
                return Err(format!("{route:?}: a connect is left pending"));
            }
            if after >= Duration::from_secs(1) {
                return Err(format!("{route:?}: ended {after:?} after the cancel"));
            }
            Ok(())
        }));
    }

    /// A URL context's download keeps the build's bounds: past its size it
    /// fails, a stalled server ends at the per-read limit, a cancelled
    /// build sends nothing; a whole answer comes with its Last-Modified.
    #[test]
    fn a_url_context_download_stops_at_its_size_a_stall_and_the_cancel() {
        use std::io::{BufRead as _, BufReader};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            for i in 0..3 {
                let (mut c, _) = l.accept().unwrap();
                let mut r = BufReader::new(c.try_clone().unwrap());
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).unwrap();
                    if h == "\r\n" || h.is_empty() {
                        break;
                    }
                }
                if i == 2 {
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nLast-Modified: Tue, 14 Nov 2023 22:18:22 GMT\r\nContent-Length: 3\r\n\r\nabc");
                    continue;
                }
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 100000\r\n\r\n");
                let _ = c.write_all(&[b'a'; 1000]);
                std::thread::sleep(Duration::from_secs(if i == 0 { 0 } else { 3 }));
                let _ = c.write_all(&[b'a'; 99000]);
            }
        });
        let url = format!("http://127.0.0.1:{port}/context.tar");
        let none = Cancel::default();
        let e = get_bounded(&url, &mut Vec::new(), 500, Duration::from_secs(30), Duration::from_secs(30), &none).unwrap_err();
        assert!(e.to_string().contains("larger than the limit of 500 bytes"), "{e}");
        let t = std::time::Instant::now();
        assert!(get_bounded(&url, &mut Vec::new(), 1 << 20, Duration::from_secs(30), Duration::from_millis(300), &none).is_err());
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let cancel = Cancel::default();
        cancel.cancel();
        assert_eq!(get_bounded(&url, &mut Vec::new(), 1 << 20, Duration::from_secs(30), Duration::from_secs(30), &cancel).unwrap_err().to_string(), CANCELED);
        let mut out = Vec::new();
        let r = get_bounded(&url, &mut out, 1 << 20, Duration::from_secs(30), Duration::from_secs(30), &none).unwrap();
        assert_eq!((r.status, r.last_modified.as_deref(), out.as_slice()), (200, Some("Tue, 14 Nov 2023 22:18:22 GMT"), &b"abc"[..]));
        srv.join().unwrap();
    }

    #[test]
    fn redirects_are_resolved_as_rfc3986_says_and_keep_a_urls_user_only_relatively() {
        let at = |from: &str, loc: &str| redirect_url(from, loc);
        // An absolute Location replaces the whole URL (and its user).
        assert_eq!(at("http://example.com/a/b", "http://other.example.com/c").unwrap(), "http://other.example.com/c");
        assert_eq!(at("http://u:pw@h:1/a/b", "http://h:1/c").unwrap(), "http://h:1/c");
        // Root-relative, relative, query-only and network-path references keep
        // the base's scheme and authority (the URL's own user included).
        assert_eq!(at("https://example.com/a/b", "/c").unwrap(), "https://example.com/c");
        assert_eq!(at("https://example.com/a/b", "c/d").unwrap(), "https://example.com/a/c/d");
        assert_eq!(at("https://example.com/a/b", "../c").unwrap(), "https://example.com/c");
        assert_eq!(at("http://h/a/b?x=1", "?y=2").unwrap(), "http://h/a/b?y=2");
        assert_eq!(at("http://u:pw@h:1/a/b", "/c").unwrap(), "http://u:pw@h:1/c");
        assert_eq!(at("https://www.wikidata.org/wiki/Special:EntityData/Q2", "//www.wikidata.org/wiki/Special:EntityData/Q2.ttl").unwrap(), "https://www.wikidata.org/wiki/Special:EntityData/Q2.ttl");
        assert_eq!(at("http://example.com/a/b", "//other.example.com/c").unwrap(), "http://other.example.com/c");
        assert_eq!(at("https://example.com/x", "//other.example.com:8443/y?q=1").unwrap(), "https://other.example.com:8443/y?q=1");
        // Above the root, another scheme, or a broken Location is refused.
        assert!(at("http://h/a/b", "../../../c").is_err());
        assert!(at("http://h/a/b", "ftp://h/c").is_err());
        assert!(at("http://h/a/b", "http://[bad").is_err());
    }

    #[test]
    fn default_buildfetch_checks_router_ports_on_redirects_and_resolved_addresses() {
        let policy = Policy { loopback: true, routes: |p| matches!(p, 80 | 443 | 17890), bridges: None };
        for host in ["localhost", "demo.kiri.localhost", "host.kiri.internal", "host.docker.internal", "gateway.docker.internal",
                     "127.1", "2130706433", "[::1]", "[::ffff:127.0.0.1]", "[64:ff9b::127.0.0.1]"] {
            for url in [format!("http://{host}/"), format!("https://{host}/"), format!("http://{host}:17890/")] {
                assert!(policy.refused_destination(&url.parse().unwrap()).is_some(), "{url}");
            }
            assert!(policy.refused_destination(&format!("http://{host}:17891/").parse().unwrap()).is_none(), "{host}");
        }
        for ip in ["10.1.2.3", "192.168.1.1", "fd00::1", "2001:db8::2", "64:ff9b:1::192.0.2.1", "64:ff9b:1:c000:2:100::"] {
            assert!(policy.refusal(ip.parse().unwrap(), 80).is_none());
        }
        assert!(policy.check_addr(&"127.3.2.1:17890".parse().unwrap()).is_err());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let srv = std::thread::spawn(move || {
            use std::io::Read;
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0; 4096];
            assert!(stream.read(&mut buf).unwrap() > 0);
            stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://demo.kiri.localhost:17890/\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let err = policy.get(&url, &mut Vec::new(), &Cancel::default()).unwrap_err();
        srv.join().unwrap();
        assert!(err.to_string().contains("refused build destination 127.0.0.1:17890"), "{err}");
    }

    #[test]
    fn buildfetch_checks_live_ipv4_and_ipv6_bridge_prefixes() {
        use super::super::network::{Settings, parse_ipam_both};
        let dir = std::env::temp_dir().join(format!("kiri-fetch-bridges-{}", std::process::id()));
        let engine = super::super::engine::boot_without_vm(&dir);
        let policy = Policy { bridges: Some(engine.clone()), ..test_policy() };
        let (ipam, ipam6) = parse_ipam_both(&serde_json::json!({"Config": [
            {"Subnet": "10.97.4.0/24"}, {"Subnet": "fd00:1234::/64"}
        ]})).unwrap();
        engine.network_create("fetch-test", Settings { ipam, ipam6, ipv6: true, ..Default::default() }).unwrap();
        for addr in ["10.97.4.2:8080", "[::ffff:10.97.4.2]:80", "[64:ff9b::10.97.4.2]:80", "[fd00:1234::2]:80"] {
            assert!(policy.check_addr(&addr.parse().unwrap()).is_err(), "{addr}");
        }
        assert!(policy.check_addr(&"[fd00:1234:0:1::2]:80".parse().unwrap()).is_ok());
        engine.network_remove("fetch-test").unwrap();
        assert!(policy.check_addr(&"10.97.4.2:8080".parse().unwrap()).is_ok());
        drop(policy);
        drop(engine);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn default_buildfetch_refuses_special_destinations_before_dial() {
        for url in [
            "http://169.254.169.254/latest/", "http://0xa9fea9fe/", "http://[::ffff:169.254.169.254]/",
            "http://[64:ff9b::169.254.169.254]/", "http://0/", "http://[::]/", "http://[fe80::1%25en0]/",
            "http://224.0.0.1/", "http://[ff02::1]/", "http://255.255.255.255/", "http://198.19.248.254/",
            "http://192.168.64.1/", "http://192.168.65.254/", "http://[fd00:ec2::254]/",
            "http://[64:ff9b:1::169.254.169.254]/", "http://[64:ff9b:1:a9fe:a9:fe00::]/",
        ] {
            let err = get_bounded(url, &mut Vec::new(), 100, Duration::from_millis(200), Duration::from_millis(100), &Cancel::default()).unwrap_err();
            assert!(err.to_string().contains("refused"), "{url}: {err}");
        }
    }

    #[test]
    fn host_loopback_off_refuses_loopback_link_local_and_host_names_only() {
        let policy = Policy { loopback: false, ..test_policy() };
        let refused = |u: &str| policy.refused_destination(&u.parse().unwrap()).is_some();
        for u in [
            "http://127.0.0.1/x",
            "http://127.1.2.3/x",
            "http://127.1/x",
            "http://127.0.1/x",
            "http://2130706433/x",
            "http://0x7f000001/x",
            "http://0177.0.0.1/x",
            "http://0/x",
            "http://localhost/x",
            "http://app.localhost/x",
            "http://LOCALHOST./x",
            "http://host.docker.internal:8999/x",
            "http://host.kiri.internal/x",
            "http://gateway.docker.internal/x",
            "http://0.0.0.0/x",
            "http://[::1]/x",
            "http://[::]/x",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/x",
            "http://[fe80::1%25en0]/x",
            "http://[::ffff:127.0.0.1]/x",
            "http://[::ffff:169.254.169.254]/x",
            "http://[64:ff9b::127.0.0.1]/x",
            "http://[64:ff9b::169.254.169.254]/x",
            "http://224.0.0.1/x",
            "http://255.255.255.255/x",
        ] {
            assert!(refused(u), "{u} must be refused with KIRI_HOST_LOOPBACK=off");
        }
        // Public addresses, private LAN addresses, and names that only look
        // like the host names are still fetched (the flag is about loopback).
        for u in [
            "http://93.184.216.34/x",
            "http://10.0.0.5/x",
            "http://192.168.1.10/x",
            "http://[2606:4700:4700::1111]/x",
            "http://[64:ff9b::93.184.216.34]/x",
            "http://example.com/x",
            "http://host.docker.internal.example.com/x",
            "http://notlocalhost/x",
        ] {
            assert!(!refused(u), "{u} must still be fetched with KIRI_HOST_LOOPBACK=off");
        }
        assert_eq!(parse_legacy_ipv4("127.1"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_legacy_ipv4("2130706433"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_legacy_ipv4("0177.0.0.1"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_legacy_ipv4("0x7f000001"), Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(parse_legacy_ipv4("example.com"), None);
    }

    /// `KIRI_HOST_LOOPBACK=off` also keeps a build's host-side `ADD <url>` /
    /// URL-context fetch away from the host's loopback and link-local
    /// addresses, as it does for a container's own connections (#995).
    #[test]
    fn host_loopback_off_refuses_host_names_and_loopback_addresses() {
        const CHILD: &str = "KIRI_TEST_BUILDFETCH_HOST_LOOPBACK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "daemon::buildfetch::tests::host_loopback_off_refuses_host_names_and_loopback_addresses", "--test-threads=1"])
                .env("KIRI_HOST_LOOPBACK", "off")
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"), "the child test did not run");
            return;
        }
        // A listener on the host's loopback that a refused fetch must not reach.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let port = l.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (a2, s2) = (accepted.clone(), stop.clone());
        let srv = std::thread::spawn(move || {
            while !s2.load(std::sync::atomic::Ordering::SeqCst) {
                if let Ok((mut c, _)) = l.accept() {
                    a2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        for url in [
            format!("http://127.0.0.1:{port}/x"),
            format!("http://localhost:{port}/x"),
            format!("http://host.docker.internal:{port}/x"),
            format!("http://host.kiri.internal:{port}/x"),
            format!("http://gateway.docker.internal:{port}/x"),
            "http://[::1]:9/x".to_owned(),
            "http://169.254.169.254/latest/meta-data/".to_owned(),
            "http://0.0.0.0:9/x".to_owned(),
            "http://[fe80::1]:9/x".to_owned(),
        ] {
            let mut out = Vec::new();
            let e = get(&url, &mut out, &Cancel::default()).expect_err(&url);
            assert!(e.to_string().contains("KIRI_HOST_LOOPBACK"), "{url}: {e}");
            assert!(out.is_empty(), "{url}");
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        srv.join().unwrap();
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0, "a refused fetch reached the host's loopback listener");

        // A redirect to the host's loopback is refused at the hop too: the
        // server lives on a non-loopback local address (when there is one),
        // so the first hop is allowed and the second must not be dialled.
        if let Some(lan) = non_loopback_ipv4() {
            let loopback = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            loopback.set_nonblocking(true).unwrap();
            let lo_port = loopback.local_addr().unwrap().port();
            let stop2 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (a3, s3) = (accepted.clone(), stop2.clone());
            let lo_srv = std::thread::spawn(move || {
                while !s3.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Ok((mut c, _)) = loopback.accept() {
                        a3.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok");
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            let redir = std::net::TcpListener::bind((lan, 0)).unwrap();
            redir.set_nonblocking(true).unwrap();
            let redir_port = redir.local_addr().unwrap().port();
            let answer = format!("HTTP/1.1 302 Found\r\nConnection: close\r\nLocation: http://127.0.0.1:{lo_port}/x\r\nContent-Length: 0\r\n\r\n");
            let s4 = stop2.clone();
            let redir_srv = std::thread::spawn(move || {
                while !s4.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Ok((mut c, _)) = redir.accept() {
                        use std::io::Read as _;
                        let mut buf = [0u8; 1024];
                        let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = c.read(&mut buf);
                        let _ = c.write_all(answer.as_bytes());
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            });
            let mut out = Vec::new();
            let e = get(&format!("http://{lan}:{redir_port}/r"), &mut out, &Cancel::default()).expect_err("redirect to loopback");
            assert!(e.to_string().contains("KIRI_HOST_LOOPBACK"), "{e}");
            stop2.store(true, std::sync::atomic::Ordering::SeqCst);
            lo_srv.join().unwrap();
            redir_srv.join().unwrap();
            assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0, "a redirect reached the host's loopback listener");
        }
    }

    #[derive(Debug)]
    struct ProxyResolver {
        proxy: SocketAddr,
        targets: Vec<SocketAddr>,
    }

    impl ureq::unversioned::resolver::Resolver for ProxyResolver {
        fn resolve(&self, uri: &ureq::http::Uri, config: &ureq::config::Config, _: NextTimeout) -> Result<ResolvedSocketAddrs, ureq::Error> {
            let mut out = self.empty();
            if std::ptr::eq(uri, config.proxy().unwrap().uri()) {
                out.push(self.proxy);
            } else if self.targets.is_empty() {
                return Err(ureq::Error::HostNotFound);
            } else {
                for &addr in &self.targets {
                    out.push(addr);
                }
            }
            Ok(out)
        }
    }

    fn proxy_agent(protocol: &str, proxy: SocketAddr, targets: &[&str], loopback: bool) -> ureq::Agent {
        use ureq::unversioned::transport::{Connector as _, RustlsConnector};
        let cancel = Cancel::default();
        let cfg = ureq::Agent::config_builder()
            .proxy(Some(ureq::Proxy::new(&format!("{protocol}://proxy.example.test:{}", proxy.port())).unwrap()))
            .timeout_global(Some(Duration::from_secs(2)))
            .build();
        let policy = Policy { loopback, bridges: None, routes: |p| p == 443 };
        let connector = ()
            .chain(GuardedConnectProxy { cancel: cancel.clone(), policy: policy.clone() })
            .chain(Socks5 { cancel: cancel.clone(), policy })
            .chain(Tcp { cancel })
            .chain(RustlsConnector::default());
        let targets = targets.iter().map(|a| a.parse().unwrap()).collect();
        ureq::Agent::with_parts(cfg, connector, ProxyResolver { proxy, targets })
    }

    #[test]
    fn buildfetch_only_allows_remote_dns_for_a_remote_proxy_by_default() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let local = proxy.local_addr().unwrap();
        proxy.set_nonblocking(true).unwrap();
        let url = "http://corporate.example.test:8080/";
        for protocol in ["http", "socks5h"] {
            let err = proxy_agent(protocol, local, &[], true).get(url).call().unwrap_err();
            assert!(err.to_string().contains("cannot verify"), "{err}");
            let mixed = ["192.0.2.1:8080", "169.254.169.254:8080"];
            let err = proxy_agent(protocol, local, &mixed, true).get(url).call().unwrap_err();
            assert!(err.to_string().contains("refused build destination"), "{err}");
        }
        assert!(proxy.accept().is_err());

        let Some(ip) = non_loopback_ipv4() else { return };
        let proxy = std::net::TcpListener::bind((ip, 0)).unwrap();
        let addr = proxy.local_addr().unwrap();
        for protocol in ["http", "socks5h"] {
            let err = proxy_agent(protocol, addr, &[], false).get(url).call().unwrap_err();
            assert!(err.to_string().contains("KIRI_HOST_LOOPBACK"), "{err}");
        }
        let srv = std::thread::spawn(move || {
            use std::io::Read;
            for socks in [false, true] {
                let (mut c, _) = proxy.accept().unwrap();
                c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                if socks {
                    let mut hello = [0; 3];
                    c.read_exact(&mut hello).unwrap();
                    assert_eq!(hello, [5, 1, 0]);
                    c.write_all(&[5, 0]).unwrap();
                    let mut header = [0; 5];
                    c.read_exact(&mut header).unwrap();
                    assert_eq!(&header[..4], &[5, 1, 0, 3]);
                    let mut name = vec![0; header[4] as usize + 2];
                    c.read_exact(&mut name).unwrap();
                    assert_eq!(&name[..name.len() - 2], b"corporate.example.test");
                    assert_eq!(&name[name.len() - 2..], &8080u16.to_be_bytes());
                    c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                } else {
                    assert!(hostile::read_request(&mut c).starts_with("CONNECT corporate.example.test:8080 HTTP/1.1\r\n"));
                    c.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                }
                assert!(hostile::read_request(&mut c).starts_with("GET / HTTP/1.1"));
                c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        for protocol in ["http", "socks5h"] {
            assert_eq!(proxy_agent(protocol, addr, &[], true).get(url).call().unwrap().status(), 200);
        }
        srv.join().unwrap();
    }

    #[test]
    fn buildfetch_retries_checked_ipv4_after_proxy_rejects_ipv6() {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let agent = proxy_agent("http", proxy.local_addr().unwrap(), &["[2001:db8::1]:80", "192.0.2.1:80"], false);
        let srv = std::thread::spawn(move || {
            let (mut v6, _) = proxy.accept().unwrap();
            assert!(hostile::read_request(&mut v6).starts_with("CONNECT [2001:db8::1]:80 HTTP/1.1\r\n"));
            v6.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").unwrap();
            let (mut v4, _) = proxy.accept().unwrap();
            assert!(hostile::read_request(&mut v4).starts_with("CONNECT 192.0.2.1:80 HTTP/1.1\r\n"));
            v4.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
            assert!(hostile::read_request(&mut v4).to_ascii_lowercase().contains("host: dual.example.test"));
            v4.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        assert_eq!(agent.get("http://dual.example.test/").call().unwrap().status(), 200);
        srv.join().unwrap();
    }

    /// With `KIRI_HOST_LOOPBACK=off`, configured HTTP and SOCKS5/SOCKS5h proxies
    /// still cannot be used to reach loopback or legacy IPv4 aliases, and SOCKS5
    /// sends the checked IP address (`ATYP=0x01`/`0x04`) instead of a domain name.
    #[test]
    fn host_loopback_off_blocks_http_and_socks5_proxy_bypass() {
        const CHILD: &str = "KIRI_TEST_BUILDFETCH_PROXY_LOOPBACK_CHILD";
        match std::env::var(CHILD).as_deref() {
            Ok("http") => {
                let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                proxy.set_nonblocking(true).unwrap();
                let proxy_port = proxy.local_addr().unwrap().port();
                let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let (s_seen, s_stop) = (seen.clone(), stop.clone());
                let srv = std::thread::spawn(move || {
                    while !s_stop.load(std::sync::atomic::Ordering::SeqCst) {
                        if let Ok((mut c, _)) = proxy.accept() {
                            use std::io::Read as _;
                            let _ = c.set_nonblocking(false);
                            s_seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                            let mut req_bytes = Vec::new();
                            let mut chunk = [0u8; 512];
                            while !req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                                match c.read(&mut chunk) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => req_bytes.extend_from_slice(&chunk[..n]),
                                }
                            }
                            if req_bytes.starts_with(b"CONNECT ") {
                                let _ = c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                                let mut inner = Vec::new();
                                while !inner.windows(4).any(|w| w == b"\r\n\r\n") {
                                    match c.read(&mut chunk) {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => inner.extend_from_slice(&chunk[..n]),
                                    }
                                }
                            }
                            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 9\r\n\r\nvia-proxy");
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                });
                static HTTP_PROXY_URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                HTTP_PROXY_URL.set(format!("http://127.0.0.1:{proxy_port}")).unwrap();
                // Include localhost/127.0.0.1 in NO_PROXY (the common pairing):
                // the loopback proxy itself must still be reachable for public
                // targets while fetching the proxy's own URL is refused.
                kiri_image::set_proxy_source(|| {
                    Some(Some((
                        HTTP_PROXY_URL.get().unwrap().clone(),
                        vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
                    )))
                });

                let proxy_self = format!("http://127.0.0.1:{proxy_port}/x");
                for bad in [
                    proxy_self.as_str(),
                    "http://127.0.0.1:9/x",
                    "http://127.1:9/x",
                    "http://2130706433:9/x",
                    "http://0177.0.0.1:9/x",
                    "http://localhost:9/x",
                    "http://[64:ff9b::127.0.0.1]:9/x",
                    "http://nonexistent.invalid/x",
                ] {
                    let mut out = Vec::new();
                    let err = get(bad, &mut out, &Cancel::default()).expect_err(bad);
                    assert!(err.to_string().contains("KIRI_HOST_LOOPBACK"), "{bad}: {err}");
                    assert!(out.is_empty(), "{bad}");
                }
                assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0, "refused targets must not reach the HTTP proxy");

                // A non-loopback target still uses the configured loopback HTTP proxy.
                let mut ok_out = Vec::new();
                let reply = get("http://93.184.216.34:80/ok", &mut ok_out, &Cancel::default()).unwrap();
                assert_eq!((reply.status, ok_out.as_slice()), (200, &b"via-proxy"[..]));
                assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 1);

                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                srv.join().unwrap();
            }
            Ok("socks5h") => {
                let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                proxy.set_nonblocking(true).unwrap();
                let proxy_port = proxy.local_addr().unwrap().port();
                let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let atyp_seen = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0));
                let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let (s_seen, s_atyp, s_stop) = (seen.clone(), atyp_seen.clone(), stop.clone());
                let srv = std::thread::spawn(move || {
                    while !s_stop.load(std::sync::atomic::Ordering::SeqCst) {
                        if let Ok((mut c, _)) = proxy.accept() {
                            use std::io::Read as _;
                            let _ = c.set_nonblocking(false);
                            s_seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                            // SOCKS5 greeting
                            let mut greet = [0u8; 3];
                            if c.read_exact(&mut greet).is_ok() {
                                let _ = c.write_all(&[0x05, 0x00]);
                                let mut hdr = [0u8; 4];
                                if c.read_exact(&mut hdr).is_ok() {
                                    s_atyp.store(hdr[3], std::sync::atomic::Ordering::SeqCst);
                                    let rest_len = match hdr[3] {
                                        1 => 6,
                                        4 => 18,
                                        3 => {
                                            let mut l = [0u8; 1];
                                            let _ = c.read_exact(&mut l);
                                            l[0] as usize + 2
                                        }
                                        _ => 0,
                                    };
                                    let mut rest = vec![0u8; rest_len];
                                    let _ = c.read_exact(&mut rest);
                                    let _ = c.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
                                    let mut req_buf = [0u8; 1024];
                                    let _ = c.read(&mut req_buf);
                                    let _ = c.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\nvia-socks5");
                                }
                            }
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                });
                static SOCKS_PROXY_URL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
                SOCKS_PROXY_URL.set(format!("socks5h://127.0.0.1:{proxy_port}")).unwrap();
                kiri_image::set_proxy_source(|| {
                    Some(Some((
                        SOCKS_PROXY_URL.get().unwrap().clone(),
                        vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
                    )))
                });

                let proxy_self = format!("http://127.0.0.1:{proxy_port}/x");
                for bad in [
                    proxy_self.as_str(),
                    "http://127.0.0.1:9/x",
                    "http://127.1:9/x",
                    "http://2130706433:9/x",
                    "http://localhost:9/x",
                    "http://nonexistent.invalid/x",
                ] {
                    let mut out = Vec::new();
                    let err = get(bad, &mut out, &Cancel::default()).expect_err(bad);
                    assert!(err.to_string().contains("KIRI_HOST_LOOPBACK"), "{bad}: {err}");
                    assert!(out.is_empty(), "{bad}");
                }
                assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0, "refused targets must not reach the SOCKS5h proxy");

                // A non-loopback target passes through SOCKS5h using IP ATYP (0x01), not domain ATYP (0x03).
                let mut ok_out = Vec::new();
                let reply = get("http://93.184.216.34:80/ok", &mut ok_out, &Cancel::default()).unwrap();
                assert_eq!((reply.status, ok_out.as_slice()), (200, &b"via-socks5"[..]));
                assert_eq!(atyp_seen.load(std::sync::atomic::Ordering::SeqCst), 0x01);

                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                srv.join().unwrap();
            }
            _ => {
                for mode in ["http", "socks5h"] {
                    let out = std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", "daemon::buildfetch::tests::host_loopback_off_blocks_http_and_socks5_proxy_bypass", "--test-threads=1"])
                        .env("KIRI_HOST_LOOPBACK", "off")
                        .env(CHILD, mode)
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{mode}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
                    assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"), "{mode}: child test did not run");
                }

                // Deterministic HTTPS-through-HTTP-proxy test with a custom
                // resolver: verifies CONNECT receives the checked IP (never
                // the hostname), and a hostname resolving to 127.0.0.1 is
                // refused before the proxy is dialled.
                assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
                assert_eq!(base64_encode(b"a"), "YQ==");
                assert_eq!(base64_encode(b"ab"), "YWI=");

                let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let proxy_port = proxy.local_addr().unwrap().port();
                let first_line = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
                let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let fl = first_line.clone();
                let h = hits.clone();
                proxy.set_nonblocking(true).unwrap();
                let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let s = stop.clone();
                let srv = std::thread::spawn(move || {
                    while !s.load(std::sync::atomic::Ordering::SeqCst) {
                        if let Ok((mut c, _)) = proxy.accept() {
                            use std::io::Read as _;
                            let _ = c.set_nonblocking(false);
                            let _ = c.set_read_timeout(Some(Duration::from_millis(500)));
                            h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let mut req_bytes = Vec::new();
                            let mut chunk = [0u8; 512];
                            while !req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                                match c.read(&mut chunk) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => req_bytes.extend_from_slice(&chunk[..n]),
                                }
                            }
                            let line = String::from_utf8_lossy(&req_bytes).lines().next().unwrap_or_default().to_owned();
                            *fl.lock().unwrap() = line;
                            let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                });

                let build_agent = |protocol: &str, target_ip: std::net::IpAddr, loopback: bool| {
                    let target = SocketAddr::new(target_ip, 443);
                    proxy_agent(protocol, ([127, 0, 0, 1], proxy_port).into(), &[&target.to_string()], loopback)
                };

                // With loopback enabled, every proxy still checks DNS answers
                // against the router and metadata rules before connecting.
                for protocol in ["http", "https", "socks5", "socks5h"] {
                    for ip in ["127.0.0.1", "169.254.169.254", "::ffff:169.254.169.254"] {
                        let err = build_agent(protocol, ip.parse().unwrap(), true)
                            .get("https://rebind.example.test/secret").call().unwrap_err();
                        assert!(err.to_string().contains("refused build destination"), "{protocol} {ip}: {err}");
                    }
                }

                // 1. Hostname resolving to 127.0.0.1 is refused before touching the proxy.
                let err = build_agent("http", "127.0.0.1".parse().unwrap(), false)
                    .get("https://rebind.example.test/secret")
                    .call()
                    .unwrap_err();
                assert!(err.to_string().contains("KIRI_HOST_LOOPBACK"), "{err}");
                assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0, "loopback rebind must not dial proxy");

                // 2. Hostname resolving to 93.184.216.34 sends CONNECT with the checked IP, never the hostname.
                let _ = build_agent("http", "93.184.216.34".parse().unwrap(), false)
                    .get("https://rebind.example.test/ok")
                    .call();
                assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
                let got_connect = first_line.lock().unwrap().clone();
                assert_eq!(got_connect, "CONNECT 93.184.216.34:443 HTTP/1.1", "CONNECT must pin the checked IP, not hostname: {got_connect:?}");

                stop.store(true, std::sync::atomic::Ordering::SeqCst);
                srv.join().unwrap();
            }
        }
    }

    /// A local non-loopback IPv4 address (none on a host without a network).
    fn non_loopback_ipv4() -> Option<std::net::Ipv4Addr> {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        s.connect("192.0.2.1:9").ok()?;
        match s.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
            _ => None,
        }
    }
}
