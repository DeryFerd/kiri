//! Container domains: `http://<name>.kiri.local` reaches a running
//! container's HTTP port, and Compose services answer at
//! `<service>.<project>.kiri.local`. dns.rs points those names at loopback;
//! `*.kiri.localhost` works too, with no setup, since macOS resolves
//! `*.localhost` by itself. An unprivileged process may listen on port 80 on
//! the wildcard address, so serving needs no root. Only connections from
//! this Mac are served.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use super::engine::Engine;

/// Largest request head read before routing.
const MAX_HEAD: usize = 64 * 1024;

/// How often a router that stepped aside tries its port again.
const RECLAIM_EVERY: Duration = Duration::from_secs(3);

/// Where the domain routers listen: only macOS needs the wildcard (the VM
/// reaches the router over its own network); on a Linux host or in WSL the
/// router is for this machine alone, so it stays on loopback.
fn router_addrs(port: u16) -> [String; 2] {
    if cfg!(target_os = "macos") {
        [format!("0.0.0.0:{port}"), format!("[::]:{port}")]
    } else {
        [format!("127.0.0.1:{port}"), format!("[::1]:{port}")]
    }
}

/// One router: plain HTTP, or HTTPS with tls.rs's certificates.
struct Router {
    port: u16,
    engine: Arc<Engine>,
    tls: Option<Arc<rustls::ServerConfig>>,
    /// How many addresses it listened on at start (IPv4, and IPv6 where
    /// the host has it): taking the port back needs them all again.
    want: std::sync::atomic::AtomicUsize,
    /// While serving: one wake pipe and accept thread per listener. Empty
    /// while it has stepped aside for a container.
    serving: Mutex<Vec<(OwnedFd, JoinHandle<()>)>>,
}

/// The routers, for a container that publishes their port (`step_aside`).
static ROUTERS: Mutex<Vec<Arc<Router>>> = Mutex::new(Vec::new());

impl Router {
    /// Binds the router's addresses and starts their accept threads; an
    /// error when fewer than `min` (at least one) could be bound, so a
    /// router never comes back on IPv6 alone while a container has IPv4.
    fn listen(self: &Arc<Self>, min: usize) -> io::Result<Vec<(OwnedFd, JoinHandle<()>)>> {
        let listeners: Vec<TcpListener> = router_addrs(self.port).iter().filter_map(|a| TcpListener::bind(a).ok()).collect();
        if listeners.len() < min.max(1) {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, format!("port {} is taken", self.port)));
        }
        let mut out = Vec::new();
        for listener in listeners {
            listener.set_nonblocking(true)?;
            let (wake_r, wake_w) = super::ports::pipe()?;
            let me = self.clone();
            let name = if self.tls.is_some() { "kiri-domains-tls" } else { "kiri-domains" };
            out.push((wake_w, std::thread::Builder::new().name(name.into()).spawn(move || me.accept(&listener, &wake_r))?));
        }
        Ok(out)
    }

    /// Serves `listener` until its wake pipe closes; the listener closes with it.
    fn accept(&self, listener: &TcpListener, wake: &OwnedFd) {
        loop {
            let mut fds = [
                libc::pollfd { fd: listener.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            // SAFETY: polling two descriptors we own.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return;
            }
            if fds[1].revents != 0 {
                return; // stepped aside
            }
            while let Ok((conn, _)) = listener.accept() {
                let _ = conn.set_nonblocking(false);
                // A client that never finishes its request must not hold a thread forever.
                let _ = conn.set_read_timeout(Some(Duration::from_secs(30)));
                let (engine, tls) = (self.engine.clone(), self.tls.clone());
                let _ = std::thread::Builder::new().name("kiri-domain-conn".into()).spawn(move || {
                    let _ = match tls {
                        Some(config) => serve_tls(conn, &engine, config),
                        None => serve(conn, &engine),
                    };
                });
            }
        }
    }

    /// Stops serving; returns once every listener is closed.
    fn stop(&self) -> bool {
        let threads = std::mem::take(&mut *self.serving.lock().unwrap_or_else(PoisonError::into_inner));
        let stopped = !threads.is_empty();
        for (wake, thread) in threads {
            drop(wake);
            let _ = thread.join();
        }
        stopped
    }
}

/// A container is publishing host `port` and found it taken: when a router
/// holds it, the router lets it go, so the container gets the port (Laravel
/// Sail's `80:80`, say), and `true` says to bind again. Container names on
/// that port pause meanwhile; the router takes the port back once it is
/// free (`reclaim`). Other routers, and other ports, are left alone.
pub fn step_aside(port: u16) -> bool {
    let _one = MOVING.lock().unwrap_or_else(PoisonError::into_inner);
    let routers: Vec<Arc<Router>> = ROUTERS.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|r| r.port == port).cloned().collect();
    let mut stepped = false;
    for r in routers {
        if r.stop() {
            crate::diag::info!("a container publishes the container-domain router's port: the router lets it go until it is free", port = port);
            stepped = true;
        }
    }
    stepped
}

/// Whether a router serves `port` now. Containers reach the Mac's loopback
/// through host.docker.internal (ports::host_bound), and the router routes
/// by Host header alone: through it a container would reach every other
/// container, whatever network it is on.
pub fn routes(port: u16) -> bool {
    let _one = MOVING.lock().unwrap_or_else(PoisonError::into_inner);
    ROUTERS.lock().unwrap_or_else(PoisonError::into_inner).iter().any(|r| r.port == port && !r.serving.lock().unwrap_or_else(PoisonError::into_inner).is_empty())
}

/// Every few seconds, a router that stepped aside tries its port again.
fn reclaim() {
    loop {
        std::thread::sleep(RECLAIM_EVERY);
        reclaim_idle();
    }
}

fn reclaim_idle() {
    let _one = MOVING.lock().unwrap_or_else(PoisonError::into_inner);
    for r in ROUTERS.lock().unwrap_or_else(PoisonError::into_inner).iter() {
        let mut serving = r.serving.lock().unwrap_or_else(PoisonError::into_inner);
        if serving.is_empty()
            && let Ok(threads) = r.listen(r.want.load(std::sync::atomic::Ordering::Relaxed))
        {
            *serving = threads;
            crate::diag::info!("the container-domain router has its port again", port = r.port);
        }
    }
}

/// Start the take-back thread before binding. A failure must never leave
/// an active listener missing from the policy registry.
fn ensure_reclaim() -> io::Result<()> {
    static RECLAIMING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !RECLAIMING.swap(true, std::sync::atomic::Ordering::Relaxed)
        && let Err(e) = std::thread::Builder::new().name("kiri-domains-reclaim".into()).spawn(reclaim)
    {
        RECLAIMING.store(false, std::sync::atomic::Ordering::Relaxed);
        return Err(e);
    }
    Ok(())
}

/// A router on `port`, listening; an error when the port is taken.
fn bind_router(engine: Arc<Engine>, port: u16, tls: Option<Arc<rustls::ServerConfig>>) -> io::Result<Arc<Router>> {
    let router = Arc::new(Router { port, engine, tls, want: 0.into(), serving: Mutex::new(Vec::new()) });
    let threads = router.listen(1)?;
    router.want.store(threads.len(), std::sync::atomic::Ordering::Relaxed);
    *router.serving.lock().unwrap_or_else(PoisonError::into_inner) = threads;
    Ok(router)
}

fn start_router(engine: Arc<Engine>, kind: Kind, tls: Option<Arc<rustls::ServerConfig>>) -> io::Result<u16> {
    let _one = MOVING.lock().unwrap_or_else(PoisonError::into_inner);
    let port = kind.port();
    let how = if env_port(kind.var()).is_some() { format!("set {}", kind.var()) } else { "pick another in Settings → Domains".into() };
    ensure_reclaim()?;
    let router = bind_router(engine, port, tls).map_err(|_| io::Error::new(io::ErrorKind::AddrInUse, format!("port {port} is taken; {how}")))?;
    ROUTERS.lock().unwrap_or_else(PoisonError::into_inner).push(router);
    Ok(port)
}

/// Starts the HTTPS router on port 443, or the port Settings → Domains (or
/// `KIRI_HTTPS_PORT`) gives: the same routing, behind TLS with certificates
/// from tls.rs. Returns the port.
pub fn start_tls(engine: Arc<Engine>) -> io::Result<u16> {
    start_router(engine, Kind::Https, Some(super::tls::server_config()?))
}

/// Starts the router on port 80, or the port Settings → Domains (or
/// `KIRI_HTTP_PORT`) gives. Returns the port.
pub fn start(engine: Arc<Engine>) -> io::Result<u16> {
    start_router(engine, Kind::Http, None)
}

/// The two routers.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Http,
    Https,
}

impl Kind {
    fn var(self) -> &'static str {
        match self {
            Kind::Http => "KIRI_HTTP_PORT",
            Kind::Https => "KIRI_HTTPS_PORT",
        }
    }
    fn key(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Https => "https",
        }
    }
    fn default(self) -> u16 {
        match self {
            Kind::Http => 80,
            Kind::Https => 443,
        }
    }
    /// The port it should use: the environment variable, then Settings →
    /// Domains (`~/.kiri/domains.json`), then 80 or 443.
    fn port(self) -> u16 {
        env_port(self.var()).or_else(|| saved_port(self)).unwrap_or(self.default())
    }
    /// The running router, serving or stepped aside.
    fn router(self) -> Option<Arc<Router>> {
        ROUTERS.lock().unwrap_or_else(PoisonError::into_inner).iter().find(|r| r.tls.is_some() == (self == Kind::Https)).cloned()
    }
}

fn env_port(var: &str) -> Option<u16> {
    std::env::var(var).ok().and_then(|p| p.trim().parse().ok()).filter(|&p| p != 0)
}

/// Settings → Domains keeps the routers' ports here.
fn settings_path() -> Option<std::path::PathBuf> {
    super::state_dir().ok().map(|d| d.join("domains.json"))
}

/// Settings file path for offline `kiri domains set` and `kiri domains reset`
/// when the daemon is not running (#744). On Linux as root, `kiri.service`
/// sets `HOME=/var/lib/kiri-daemon` while interactive root shells have
/// `HOME=/root`; use `/var/lib/kiri-daemon` when present and no custom `HOME`
/// or `KIRI_SOCKET` overrides it.
fn offline_settings_path() -> io::Result<std::path::PathBuf> {
    // SAFETY: `geteuid` has no preconditions.
    #[cfg(target_os = "linux")]
    if unsafe { libc::geteuid() } == 0
        && std::env::var_os("KIRI_SOCKET").is_none()
        && std::env::var_os("HOME").is_none_or(|h| h == "/root")
        && std::path::Path::new("/var/lib/kiri-daemon").is_dir()
    {
        return Ok(std::path::PathBuf::from("/var/lib/kiri-daemon").join(crate::flavor::STATE.get()).join("domains.json"));
    }
    Ok(super::state_dir()?.join("domains.json"))
}

fn saved_port_at(path: &std::path::Path, kind: Kind) -> Option<u16> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    v[kind.key()].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|&p| p != 0)
}

fn saved_port(kind: Kind) -> Option<u16> {
    saved_port_at(&settings_path()?, kind)
}

fn offline_report_at(path: &std::path::Path, env: impl Fn(Kind) -> Option<u16>) -> serde_json::Value {
    let mut v = serde_json::json!({});
    for kind in [Kind::Http, Kind::Https] {
        let env_p = env(kind);
        let port = env_p.or_else(|| saved_port_at(path, kind)).unwrap_or(kind.default());
        v[kind.key()] = serde_json::json!({
            "port": port,
            "default": kind.default(),
            "running": false,
            "serving": false,
            "env": env_p.map(|_| kind.var()),
        });
    }
    v
}

fn set_ports_offline_at(
    path: &std::path::Path,
    http: Option<u16>,
    https: Option<u16>,
    env: impl Fn(Kind) -> Option<u16>,
) -> Result<serde_json::Value, String> {
    let cur_http = env(Kind::Http).or_else(|| saved_port_at(path, Kind::Http)).unwrap_or(Kind::Http.default());
    let cur_https = env(Kind::Https).or_else(|| saved_port_at(path, Kind::Https)).unwrap_or(Kind::Https.default());
    let http = http.unwrap_or(cur_http);
    let https = https.unwrap_or(cur_https);
    if http == 0 || https == 0 {
        return Err("ports must be 1 to 65535".into());
    }
    if http == https {
        return Err("HTTP and HTTPS need different ports".into());
    }
    for (kind, want) in [(Kind::Http, http), (Kind::Https, https)] {
        if let Some(p) = env(kind)
            && p != want
        {
            return Err(format!("{} sets this port to {p}; remove it to choose the port here", kind.var()));
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::json!({"http": http, "https": https}).to_string())
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| e.to_string())?;
    Ok(offline_report_at(path, env))
}

fn reset_offline_at(
    path: &std::path::Path,
    env: impl Fn(Kind) -> Option<u16>,
) -> Result<serde_json::Value, String> {
    if let Err(e) = std::fs::remove_file(path)
        && e.kind() != io::ErrorKind::NotFound
    {
        return Err(e.to_string());
    }
    Ok(offline_report_at(path, env))
}

/// Updates saved router ports on disk when the daemon is not running (#744).
pub fn set_ports_offline(http: Option<u16>, https: Option<u16>) -> Result<serde_json::Value, String> {
    let path = offline_settings_path().map_err(|e| e.to_string())?;
    set_ports_offline_at(&path, http, https, |k| env_port(k.var()))
}

/// Resets saved router ports on disk when the daemon is not running (#744).
pub fn reset_offline() -> Result<serde_json::Value, String> {
    let path = offline_settings_path().map_err(|e| e.to_string())?;
    reset_offline_at(&path, |k| env_port(k.var()))
}

/// Whether this engine has router ports of its own: Kiri Dev starts its
/// routers only then, leaving 80 and 443 to the installed Kiri.
pub fn own_ports() -> bool {
    env_port(Kind::Http.var()).is_some() || settings_path().is_some_and(|p| p.exists())
}

/// Settings → Domains: the routers' ports, whether each runs and serves
/// (not while a container has its port), and which ones an environment
/// variable fixes.
pub fn report() -> serde_json::Value {
    let _one = MOVING.lock().unwrap_or_else(PoisonError::into_inner);
    report_locked()
}

// The WSL relay queries this on each dynamic connection. Snapshot both
// serving ports together, including a step-aside or reclaim in progress.
fn report_locked() -> serde_json::Value {
    let mut v = serde_json::json!({"host_loopback": super::ports::host_loopback()});
    for kind in [Kind::Http, Kind::Https] {
        let r = kind.router();
        v[kind.key()] = serde_json::json!({
            "port": r.as_ref().map_or_else(|| kind.port(), |r| r.port),
            "default": kind.default(),
            // Off: no router (its port was taken at start, or Kiri Dev
            // without ports of its own). Running but not serving: it
            // stepped aside for a container.
            "running": r.is_some(),
            "serving": r.is_some_and(|r| !r.serving.lock().unwrap_or_else(PoisonError::into_inner).is_empty()),
            "env": env_port(kind.var()).map(|_| kind.var()),
        });
    }
    v
}

/// One change of ports at a time.
static MOVING: Mutex<()> = Mutex::new(());

/// Settings → Domains: moves the routers to `http` and `https`, at once,
/// with no engine restart. Every new port is bound before an old one
/// closes, so a taken port changes nothing and says so. Saved only once it
/// worked. Connections already open finish on the old port.
pub fn set_ports(engine: &Arc<Engine>, http: u16, https: u16) -> Result<serde_json::Value, String> {
    let _one = MOVING.lock().unwrap_or_else(PoisonError::into_inner);
    if http == 0 || https == 0 {
        return Err("ports must be 1 to 65535".into());
    }
    if http == https {
        return Err("HTTP and HTTPS need different ports".into());
    }
    move_routers(engine, http, https)?;
    let path = settings_path().ok_or("HOME is not set")?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::json!({"http": http, "https": https}).to_string())
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| e.to_string())?;
    Ok(report_locked())
}

/// Moves the routers to `http` and `https` (starting one that isn't
/// running); the caller holds `MOVING`.
fn move_routers(engine: &Arc<Engine>, http: u16, https: u16) -> Result<(), String> {
    // Finish fallible configuration before opening any listeners.
    ensure_reclaim().map_err(|e| e.to_string())?;
    let mut planned = Vec::new();
    for (kind, want) in [(Kind::Http, http), (Kind::Https, https)] {
        if let Some(p) = env_port(kind.var())
            && p != want
        {
            return Err(format!("{} sets this port to {p}; remove it to choose the port here", kind.var()));
        }
        let old = kind.router();
        if old.as_ref().is_some_and(|r| r.port == want) {
            continue;
        }
        let tls = match kind {
            Kind::Https => Some(super::tls::server_config().map_err(|e| e.to_string())?),
            Kind::Http => None,
        };
        planned.push((old, want, tls));
    }
    let mut moves: Vec<(Option<Arc<Router>>, Arc<Router>)> = Vec::new();
    for (old, want, tls) in planned {
        match bind_router(engine.clone(), want, tls) {
            Ok(new) => moves.push((old, new)),
            Err(_) => {
                for (_, new) in moves {
                    new.stop();
                }
                return Err(format!("port {want} is in use; pick another"));
            }
        }
    }
    for (old, new) in moves {
        if let Some(old) = old {
            ROUTERS.lock().unwrap_or_else(PoisonError::into_inner).retain(|r| !Arc::ptr_eq(r, &old));
            old.stop();
        }
        let port = new.port;
        ROUTERS.lock().unwrap_or_else(PoisonError::into_inner).push(new);
        crate::diag::info!("the container-domain router moved", port = port);
    }
    Ok(())
}

/// The routers' ports with nothing saved, as the daemon starts them: the
/// environment's, else 80 and 443; `None` for a test copy (Kiri Dev, Kiri
/// Repro...) without KIRI_HTTP_PORT, which starts none and so never takes
/// 80 and 443 from the installed Kiri.
fn default_ports(dev: bool, env: impl Fn(Kind) -> Option<u16>) -> Option<(u16, u16)> {
    if dev && env(Kind::Http).is_none() {
        return None;
    }
    Some((env(Kind::Http).unwrap_or(Kind::Http.default()), env(Kind::Https).unwrap_or(Kind::Https.default())))
}

/// Settings → Domains back to the start: forgets the saved ports and puts
/// the routers where a restart would, with no restart. A test copy's
/// routers stop.
pub fn reset(engine: &Arc<Engine>) -> Result<serde_json::Value, String> {
    let _one = MOVING.lock().unwrap_or_else(PoisonError::into_inner);
    match default_ports(crate::flavor::dev(), |k| env_port(k.var())) {
        Some((http, https)) => move_routers(engine, http, https)?,
        None => {
            let off = std::mem::take(&mut *ROUTERS.lock().unwrap_or_else(PoisonError::into_inner));
            for r in off {
                r.stop();
                crate::diag::info!("the container-domain router stopped", port = r.port);
            }
        }
    }
    match settings_path().map(std::fs::remove_file) {
        Some(Err(e)) if e.kind() != io::ErrorKind::NotFound => return Err(e.to_string()),
        _ => {}
    }
    Ok(report_locked())
}

/// The bytes after a request head belong to exactly one body. A second
/// request, even one in the same read or TLS record, never reaches the relay.
enum Body {
    Length(u64),
    Chunked(crate::share::ChunkTracker),
    Upgraded,
}

impl Body {
    /// Forward only the current body's bytes. True once the request is complete.
    fn forward(&mut self, bytes: &[u8], out: &mut impl Write) -> io::Result<bool> {
        let (n, done) = match self {
            Self::Length(left) => {
                let n = (*left).min(bytes.len() as u64);
                *left -= n;
                (n as usize, *left == 0)
            }
            Self::Chunked(chunks) => chunks.scan(bytes).map_err(|_| io::ErrorKind::InvalidData)?,
            Self::Upgraded => (bytes.len(), false),
        };
        out.write_all(&bytes[..n])?;
        Ok(done)
    }
}

fn forward_body(body: &mut Option<Body>, bytes: &[u8], out: &mut impl Write) -> io::Result<()> {
    if let Some(pending) = body && pending.forward(bytes, out)? {
        *body = None;
    }
    Ok(())
}

struct Request {
    host: String,
    head: Vec<u8>,
    body: Body,
    upgrade: bool,
}

fn same_origin(origin: &str, host: &str, scheme: &str) -> bool {
    use ureq::http::uri::Authority;
    let Some((proto, authority)) = origin.split_once("://") else { return false };
    if !proto.eq_ignore_ascii_case(scheme) || authority.contains('@') || host.contains('@') {
        return false;
    }
    let (Ok(a), Ok(b)) = (authority.parse::<Authority>(), host.parse::<Authority>()) else { return false };
    let default = if scheme == "https" { 443 } else { 80 };
    let Some(name) = parse_host_name(authority) else { return false };
    parse_host_name(host).as_ref() == Some(&name)
        && a.port_u16().unwrap_or(default) == b.port_u16().unwrap_or(default)
}

fn local_origin(origin: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else { return false };
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        || authority.contains('@') || authority.parse::<ureq::http::uri::Authority>().is_err()
    {
        return false;
    }
    parse_host_name(authority).is_some_and(|name| {
        name == "localhost" || name.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
            || super::tls::ours(&name)
    })
}

fn request(head: &[u8], scheme: &str) -> Result<Request, u16> {
    let text = std::str::from_utf8(head).map_err(|_| 400u16)?;
    let mut lines = text.strip_suffix("\r\n\r\n").ok_or(400u16)?.split("\r\n");
    let first = lines.next().ok_or(400u16)?;
    let mut parts = first.split(' ');
    let (Some(method), Some(path), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(400);
    };
    if first.bytes().any(|b| b.is_ascii_control()) || method.is_empty() || path.is_empty() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(400);
    }
    let mut out = format!("{first}\r\n");
    let (mut host, mut origin, mut length) = (None, None, None);
    let (mut cross_site, mut upgrade, mut key, mut chunked) = (false, false, false, false);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(400u16)?;
        let name = ureq::http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| 400u16)?;
        if value.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
            return Err(400);
        }
        let value = value.trim_matches([' ', '\t']);
        match name.as_str() {
            "host" if host.replace(value).is_some() => return Err(400),
            "origin" if origin.replace(value).is_some() => return Err(400),
            "sec-fetch-site" => cross_site |= value.split(',').any(|v| v.trim().eq_ignore_ascii_case("cross-site")),
            "sec-websocket-key" => key = true,
            "upgrade" => {
                upgrade |= value.split(',').any(|v| v.trim().eq_ignore_ascii_case("websocket"));
                continue;
            }
            "connection" | "proxy-connection" | "http2-settings" => continue,
            "content-length" => {
                if length.is_some() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(400);
                }
                length = Some(value.parse::<u64>().map_err(|_| 400u16)?);
            }
            "transfer-encoding" => {
                if chunked || version == "HTTP/1.0" || !value.eq_ignore_ascii_case("chunked") {
                    return Err(400);
                }
                chunked = true;
            }
            _ => {}
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    let host = host.ok_or(400u16)?;
    // Browsers can omit Fetch Metadata on http://*.kiri.local. Origin is
    // independently authoritative, including the opaque origin "null".
    // A loopback frontend can be cross-site to a Compose service. Without
    // an Origin, cross-site metadata alone is enough to refuse a write.
    let upgrade = upgrade || key;
    if (upgrade || !matches!(method, "GET" | "HEAD" | "OPTIONS"))
        && origin.map_or(cross_site, |o| !same_origin(o, host, scheme) && !local_origin(o))
    {
        return Err(403);
    }
    if (chunked && length.is_some()) || (upgrade && (chunked || length.unwrap_or(0) != 0)) {
        return Err(400);
    }
    out.push_str(if upgrade { "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n" } else { "Connection: close\r\n\r\n" });
    let body = if chunked { Body::Chunked(crate::share::ChunkTracker::new()) } else { Body::Length(length.unwrap_or(0)) };
    Ok(Request { host: host.to_owned(), head: out.into_bytes(), body, upgrade })
}

/// A client asking for an upgrade is still speaking HTTP until the upstream
/// accepts it. Do not release buffered bytes on a declined handshake.
fn begin_request(
    req: Request,
    buffered: &[u8],
    client: &mut impl Write,
    guest: &mut impl ReadWrite,
) -> io::Result<Option<Body>> {
    guest.write_all(&req.head)?;
    let mut body = req.body;
    if req.upgrade {
        let mut reply = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let n = guest.read(&mut buf)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            reply.extend_from_slice(&buf[..n]);
            if let Some(end) = reply.windows(4).position(|w| w == b"\r\n\r\n") {
                client.write_all(&reply)?;
                client.flush()?;
                let status = reply[..end].split(|&b| b == b'\r').next().unwrap_or_default();
                if status == b"HTTP/1.1 101" || status.starts_with(b"HTTP/1.1 101 ") {
                    body = Body::Upgraded;
                }
                break;
            }
            if reply.len() > MAX_HEAD {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
    }
    Ok((!body.forward(buffered, guest)?).then_some(body))
}

fn serve(mut client: TcpStream, engine: &Engine) -> io::Result<()> {
    // The listener faces the network; only this Mac may use it.
    if !client.peer_addr()?.ip().is_loopback() {
        return Ok(());
    }
    client.set_nodelay(true)?;
    let Some((body, guest)) = route(&mut client, engine, "http")? else { return Ok(()) };
    pump_http(client, body, std::fs::File::from(guest.fd.try_clone()?))
}

fn pump_http(mut client: TcpStream, body: Option<Body>, mut from_guest: std::fs::File) -> io::Result<()> {
    let mut to_guest = from_guest.try_clone()?;
    let mut client_read = client.try_clone()?;
    let up = std::thread::Builder::new().name("kiri-domain-up".into()).spawn(move || {
        // EOF cancels some handlers. Once the body ends, only watch for
        // a disconnect and discard any pipelined requests.
        let mut body = body;
        let mut buf = [0; 16384];
        while let Ok(n) = client_read.read(&mut buf) {
            if n == 0 || forward_body(&mut body, &buf[..n], &mut to_guest).is_err() {
                break;
            }
        }
        // SAFETY: the client disconnected or framing failed. Wake the response reader too.
        unsafe { libc::shutdown(to_guest.as_raw_fd(), libc::SHUT_RDWR) };
    })?;
    let _ = io::copy(&mut from_guest, &mut client);
    // SAFETY: the response has ended. Release a blocked upload writer.
    unsafe { libc::shutdown(from_guest.as_raw_fd(), libc::SHUT_RDWR) };
    let _ = client.shutdown(Shutdown::Both);
    let _ = up.join();
    Ok(())
}

/// Reads the request head, finds the container its Host names and connects
/// to it. `None` once it has answered by itself (no such container, an
/// unreachable one, or a client that went away).
fn route(client: &mut impl ReadWrite, engine: &Engine, scheme: &str) -> io::Result<Option<(Option<Body>, kiri_vmm::VsockStream)>> {
    let mut head = Vec::with_capacity(2048);
    let mut buf = [0u8; 4096];
    let end = loop {
        let n = client.read(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if head.len() > MAX_HEAD {
            respond(client, 431, "Request Header Fields Too Large", "")?;
            return Ok(None);
        }
    };
    if end > MAX_HEAD {
        respond(client, 431, "Request Header Fields Too Large", "")?;
        return Ok(None);
    }
    let req = match request(&head[..end], scheme) {
        Ok(req) => req,
        Err(status) => {
            respond(client, status, if status == 403 { "Forbidden" } else { "Bad Request" }, "")?;
            return Ok(None);
        }
    };
    let host = req.host.as_str();
    let Some(target) = engine.route(host) else {
        if index_host(host) {
            respond(client, 200, "OK", &index_page(&engine.index(), scheme))?;
            return Ok(None);
        }
        // The running containers are listed only for this machine's own
        // names. A page reached through DNS rebinding asks with its own
        // domain as the Host, and could read the list from this answer.
        let show_running = local_host(host);
        let entries = if show_running { engine.index() } else { Vec::new() };
        let body = not_found_page(host, &entries, scheme, show_running);
        respond(client, 404, "Not Found", &body)?;
        return Ok(None);
    };
    let port = web_port(engine, &target);
    if !engine.domain_endpoint(&target) {
        respond(client, 404, "Not Found", "")?;
        return Ok(None);
    }
    match engine.relay_to(target.ip, port) {
        Ok(g) => {
            let mut relay = std::fs::File::from(g.fd.try_clone()?);
            let body = begin_request(req, &head[end..], client, &mut relay)?;
            Ok(Some((body, g)))
        }
        Err(e) => {
            respond(client, 502, "Bad Gateway", &format!("Kiri could not reach the container: {}", escape(&e.to_string())))?;
            Ok(None)
        }
    }
}

/// A running container on the index page.
pub struct IndexEntry {
    pub domain: String,
    pub name: String,
    pub project: Option<String>,
    pub service: Option<String>,
}

/// The index page's list: Compose projects as collapsible groups, then the
/// other containers as one; a hint with no containers.
fn index_html(entries: &[IndexEntry], scheme: &str) -> String {
    if entries.is_empty() {
        return "<div class=\"empty\">No running containers.<br><small>Start one with <code>docker run</code> or <code>docker compose up</code>, then refresh.</small></div>".to_owned();
    }
    let row = |e: &IndexEntry| {
        let (domain, label) = (escape(&e.domain), escape(e.service.as_deref().unwrap_or(&e.name)));
        format!("<li><span class=\"name\">{label}</span><a href=\"{scheme}://{domain}\">{domain}</a></li>")
    };
    let group = |title: String, note: String, members: &[&IndexEntry]| {
        let rows: String = members.iter().map(|e| row(e)).collect();
        format!("<details open><summary>{title} <small>{note}</small></summary><ul>{rows}</ul></details>")
    };
    let mut projects: Vec<&str> = entries.iter().filter_map(|e| e.project.as_deref()).collect();
    projects.sort_unstable();
    projects.dedup();
    let mut out = String::new();
    for project in projects {
        let members: Vec<&IndexEntry> = entries.iter().filter(|e| e.project.as_deref() == Some(project)).collect();
        out.push_str(&group(escape(project), format!("compose · {}", members.len()), &members));
    }
    let rest: Vec<&IndexEntry> = entries.iter().filter(|e| e.project.is_none()).collect();
    if !rest.is_empty() {
        out.push_str(&group("Standalone".to_owned(), rest.len().to_string(), &rest));
    }
    out
}

const INDEX_CSS: &str = r##"  :root { color-scheme: light dark; --fg:#1f2328; --muted:#6a737d; --line:#d8dee4; --bg:#fff; --card:#f6f8fa; --link:#0969da; }
  @media (prefers-color-scheme: dark) { :root { --fg:#e6edf3; --muted:#8b949e; --line:#30363d; --bg:#0d1117; --card:#161b22; --link:#58a6ff; } }
  body { font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; color:var(--fg); background:var(--bg); max-width:760px; margin:40px auto; padding:0 20px; }
  header { display:flex; align-items:center; justify-content:space-between; gap:16px; margin-bottom:20px; }
  h1 { font-size:20px; font-weight:600; margin:0; }
  h1 .sub { color:var(--muted); font-weight:400; margin-left:6px; }
  input { width:220px; padding:6px 10px; font:inherit; color:var(--fg); background:var(--card); border:1px solid var(--line); border-radius:6px; outline:none; }
  input:focus { border-color:var(--link); }
  .empty { border:1px dashed var(--line); border-radius:8px; background:var(--card); padding:28px 14px; text-align:center; color:var(--muted); }
  .empty small { display:block; margin-top:6px; }
  .empty code { font:12px ui-monospace,SFMono-Regular,Menlo,monospace; }
  #none { color:var(--muted); display:none; }
  details { border:1px solid var(--line); border-radius:8px; margin-bottom:12px; background:var(--card); }
  summary { cursor:pointer; padding:10px 14px; font-weight:600; font-size:13px; list-style:none; display:flex; align-items:center; gap:8px; }
  summary::-webkit-details-marker { display:none; }
  summary::before { content:"▸"; color:var(--muted); font-size:11px; transition:transform .12s; }
  details[open] > summary::before { transform:rotate(90deg); }
  summary small { color:var(--muted); font-weight:400; }
  ul { list-style:none; margin:0; padding:0; border-top:1px solid var(--line); background:var(--bg); border-radius:0 0 8px 8px; }
  li { display:flex; gap:12px; align-items:baseline; padding:8px 14px; }
  li + li { border-top:1px solid var(--line); }
  .name { flex:0 0 160px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  a { color:var(--link); text-decoration:none; font:13px ui-monospace,SFMono-Regular,Menlo,monospace; }
  a:hover { text-decoration:underline; }
"##;

/// The search box is shown only by the script, so a browser without
/// JavaScript gets the list alone.
const INDEX_JS: &str = r##"  const q = document.getElementById("q"), none = document.getElementById("none");
  q.hidden = false;
  document.addEventListener("keydown", e => {
    if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) {
      e.preventDefault();
      q.focus();
      q.select();
    }
  });
  const groups = [...document.querySelectorAll("details")];
  const saved = new Map(groups.map(g => [g, g.open]));
  q.addEventListener("input", () => {
    const t = q.value.trim().toLowerCase();
    let shown = 0;
    for (const g of groups) {
      const groupName = (g.querySelector("summary")?.firstChild?.textContent || "").trim().toLowerCase();
      const groupHit = Boolean(t) && groupName.includes(t);
      let any = false;
      for (const li of g.querySelectorAll("li")) {
        const hit = !t || groupHit || li.textContent.toLowerCase().includes(t);
        li.hidden = !hit;
        any = any || hit;
      }
      g.hidden = !any;
      g.open = t ? any : saved.get(g);
      if (any) shown++;
    }
    none.style.display = shown ? "none" : "block";
  });
  groups.forEach(g => g.addEventListener("toggle", () => { if (!q.value.trim()) saved.set(g, g.open); }));
"##;

/// Whether the Host is this machine by address (`localhost`, `127.0.0.1`,
/// `[::1]`) rather than a container's name: the request is for the index.
fn index_host(host: &str) -> bool {
    parse_host_name(host).is_some_and(|n| n == "localhost" || n.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback()))
}

/// The 404 page for an unknown host, including the index list styles when
/// running containers are shown so `.name` and the link stay separated.
fn not_found_page(host: &str, entries: &[IndexEntry], scheme: &str, show_running: bool) -> String {
    let running = if show_running {
        format!("<p>Running containers:</p>{}", index_html(entries, scheme))
    } else {
        String::new()
    };
    format!(
        "<!doctype html><meta charset=utf-8><title>Kiri</title><style>{INDEX_CSS}</style>\
         <h1>No running container for {}</h1>{running}",
        escape(host),
    )
}

/// The index page: the running containers under a title, with a search box.
fn index_page(entries: &[IndexEntry], scheme: &str) -> String {
    format!(
        "<!doctype html><meta charset=utf-8><title>Kiri · Running containers</title><style>{INDEX_CSS}</style>\
         <header><h1>Kiri <span class=\"sub\">Running containers</span></h1>\
         <input id=\"q\" type=\"search\" placeholder=\"Search by name…  ( / )\" hidden></header>{}\
         <p id=\"none\">No matching containers.</p><script>{INDEX_JS}</script>",
        index_html(entries, scheme),
    )
}

/// A running container a domain names, and what says which port is its
/// web port.
pub struct Target {
    pub ip: [u8; 4],
    pub id: String,
    /// `dev.kiri.http.port`: the owner said so.
    pub label: Option<u16>,
    /// Container ports published with `-p` or `-P`.
    pub published: Vec<u16>,
    /// Ports the image declares (EXPOSE) or `--expose` adds.
    pub exposed: Vec<u16>,
}

/// Ports web servers usually listen on, most likely first.
const WEB_PORTS: [u16; 14] = [80, 8080, 3000, 8000, 5000, 5173, 4200, 8888, 9000, 8081, 4000, 3001, 15672, 8443];
/// Ports that are surely not a web page: databases, queues, caches.
const NOT_WEB: [u16; 12] = [5432, 3306, 6379, 27017, 5672, 4369, 25672, 9042, 11211, 1433, 1521, 2181];

/// The ports that could be the web port, best first, and whether the first
/// is certain (the label, or the only port published): published ports
/// before ports only declared, and within each, common web ports first and
/// database and queue ports last.
fn candidates(t: &Target) -> (Vec<u16>, bool) {
    if let Some(p) = t.label {
        return (vec![p], true);
    }
    let rank = |p: &u16| WEB_PORTS.iter().position(|w| w == p).unwrap_or(if NOT_WEB.contains(p) { usize::MAX } else { WEB_PORTS.len() });
    let sorted = |v: &[u16]| {
        let mut v = v.to_vec();
        v.sort_unstable_by_key(|p| (rank(p), *p));
        v.dedup();
        v
    };
    let mut out = sorted(&t.published);
    let sure = out.len() == 1;
    out.extend(sorted(&t.exposed).into_iter().filter(|p| !t.published.contains(p)));
    (out, sure)
}

/// Of the candidates, the first the container listens on; with none
/// declared, the best port it listens on; else the first, or 80.
fn choose(cands: &[u16], listening: Option<&[u16]>) -> u16 {
    let Some(on) = listening.filter(|l| !l.is_empty()) else { return cands.first().copied().unwrap_or(80) };
    if let Some(p) = cands.iter().find(|p| on.contains(p)) {
        return *p;
    }
    if cands.is_empty() {
        let (best, _) = candidates(&Target { ip: [0; 4], id: String::new(), label: None, published: Vec::new(), exposed: on.to_vec() });
        return best[0];
    }
    cands[0]
}

/// The web port for a request: certain ones at once; otherwise asks the
/// container what it listens on, remembered for a few seconds since a page
/// opens many connections.
fn web_port(engine: &Engine, t: &Target) -> u16 {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static SEEN: Mutex<Option<HashMap<String, (Instant, u16)>>> = Mutex::new(None);
    let (cands, sure) = candidates(t);
    if sure || cands.len() == 1 && !t.exposed.is_empty() {
        return cands[0];
    }
    let fresh = |at: Instant| at.elapsed() < Duration::from_secs(10);
    if let Some(&(at, p)) = SEEN.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new).get(&t.id) {
        if fresh(at) {
            return p;
        }
    }
    let on = engine.listening(&t.id).ok().map(|(reach, _)| reach);
    let port = choose(&cands, on.as_deref());
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    let seen = seen.get_or_insert_with(HashMap::new);
    seen.retain(|_, (at, _)| fresh(*at));
    seen.insert(t.id.clone(), (Instant::now(), port));
    port
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// One HTTPS connection: TLS with the browser, plain bytes to the container,
/// pumped in one poll loop (a TLS session cannot be split across threads).
fn serve_tls(tcp: TcpStream, engine: &Engine, config: Arc<rustls::ServerConfig>) -> io::Result<()> {
    if !tcp.peer_addr()?.ip().is_loopback() {
        return Ok(());
    }
    tcp.set_nodelay(true)?;
    let conn = rustls::ServerConnection::new(config).map_err(|e| io::Error::other(e.to_string()))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let Some((body, guest)) = route(&mut tls, engine, "https")? else {
        tls.conn.send_close_notify();
        let _ = tls.flush();
        return Ok(());
    };
    pump_tls(tls, body, std::fs::File::from(guest.fd.try_clone()?))
}

fn pump_tls(mut tls: rustls::StreamOwned<rustls::ServerConnection, TcpStream>, mut body: Option<Body>, mut container: std::fs::File) -> io::Result<()> {
    let (conn, sock) = (&mut tls.conn, &mut tls.sock);
    let mut buf = vec![0u8; 64 * 1024];
    'relay: loop {
        // Keep consuming TLS records after the body, so close_notify and
        // TCP EOF still release an otherwise idle streaming response.
        loop {
            match conn.reader().read(&mut buf) {
                Ok(0) => break 'relay,
                Ok(n) => forward_body(&mut body, &buf[..n], &mut container)?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break 'relay,
            }
        }
        while conn.wants_write() {
            conn.write_tls(sock)?;
        }
        let mut fds = [
            libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: container.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: two valid pollfds, owned for the call.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let ready = |f: &libc::pollfd| f.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0;
        if ready(&fds[0]) {
            match conn.read_tls(sock) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        let _ = conn.write_tls(sock);
                        break;
                    }
                }
            }
        }
        if ready(&fds[1]) {
            match container.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => conn.writer().write_all(&buf[..n])?,
            }
        }
    }
    conn.send_close_notify();
    while conn.wants_write() {
        if conn.write_tls(sock).is_err() {
            break;
        }
    }
    Ok(())
}

fn respond(client: &mut impl Write, status: u16, reason: &str, body: &str) -> io::Result<()> {
    write!(
        client,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Parses a request `Host` header (`[::1]:80`, `127.0.0.1:80`,
/// `web.kiri.local:8080`, `web.kiri.local.`), rejecting malformed or zero
/// ports, non-IPv6 bracketed hosts, and multiple trailing dots.
pub(super) fn parse_host_name(host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() {
        return None;
    }
    let valid_port = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|n| n != 0);
    if let Some(v6) = host.strip_prefix('[') {
        let addr = match v6.split_once(']') {
            Some((addr, "")) => addr,
            Some((addr, rest)) if rest.strip_prefix(':').is_some_and(valid_port) => addr,
            _ => return None,
        };
        addr.parse::<std::net::Ipv6Addr>().ok()?;
        return Some(addr.to_ascii_lowercase());
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && valid_port(port) => name,
        Some(_) => return None,
        None => host,
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.ends_with('.') {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

/// Whether a request's Host is a name for this machine itself: `localhost`,
/// anything under `.localhost` (which always resolves to loopback), a
/// `.kiri.local` name, or a loopback address. Another site's domain is not,
/// even when its DNS answers with 127.0.0.1.
fn local_host(host: &str) -> bool {
    let Some(name) = parse_host_name(host) else { return false };
    name == "localhost" || name.ends_with(".localhost") || name.ends_with(".kiri.local") || name.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::{index_host, index_html, index_page, IndexEntry, candidates, choose, default_ports, Kind, Target};

    #[test]
    fn domains_report_live_moves_step_aside_and_reclaim() {
        use std::net::TcpListener;
        const CHILD: &str = "KIRI_TEST_DOMAIN_LIVE_CHILD";
        // Private router registry and settings, independent of other tests.
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("kiri-domain-live-{}", std::process::id()));
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "daemon::domains::tests::domains_report_live_moves_step_aside_and_reclaim"])
                .env(CHILD, "1").env("HOME", &dir).env("KIRI_HOST_LOOPBACK", "on")
                .env_remove("KIRI_HTTP_PORT").env_remove("KIRI_HTTPS_PORT")
                .output().unwrap();
            let _ = std::fs::remove_dir_all(dir);
            assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            return;
        }
        let dir = crate::daemon::state_dir().unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        let engine = crate::daemon::engine::boot_without_vm(&dir);
        let listeners = [(); 3].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let [old, tls, new] = listeners.each_ref().map(|l| l.local_addr().unwrap().port());
        drop(listeners);
        let check = |port: u16, serving: bool| {
            let report = super::report();
            assert_eq!(report["host_loopback"], true);
            assert_eq!(report["http"]["port"], port);
            assert_eq!(report["http"]["serving"], serving);
            assert_eq!(report["https"]["port"], tls);
            assert_eq!(report["https"]["serving"], true);
            assert_eq!(super::routes(port), serving);
            assert!(super::routes(tls));
        };
        super::set_ports(&engine, old, tls).unwrap();
        check(old, true);
        let policy = crate::daemon::buildfetch::Policy::for_engine(&engine);
        let url = format!("http://127.0.0.1:{old}/");
        let err = policy.get(&url, &mut Vec::new(), &Default::default()).unwrap_err();
        assert!(err.to_string().contains("refused build destination"));
        super::set_ports(&engine, new, tls).unwrap();
        assert!(!super::routes(old));
        check(new, true);
        assert!(super::step_aside(new));
        check(new, false);
        super::reclaim_idle();
        check(new, true);
    }

    #[test]
    fn domains_reject_cross_site_writes_and_websockets() {
        let parse = |method: &str, extra: &str| {
            super::request(format!("{method} / HTTP/1.1\r\nHost: app.kiri.local\r\n{extra}\r\n").as_bytes(), "http")
        };
        for origin in ["null", "https://evil.example", "http://evil.example@web.kiri.local", "http://evil.example/web.kiri.local", "http://app.kiri.local.evil.example"] {
            for (method, extra) in [("POST", ""), ("DELETE", ""), ("GET", "Upgrade: WebSocket\r\n"), ("HEAD", "Sec-WebSocket-Key: key\r\n")] {
                assert!(matches!(parse(method, &format!("Origin: {origin}\r\n{extra}")), Err(403)), "{method} {origin} {extra}");
            }
        }
        assert!(matches!(parse("POST", "Sec-Fetch-Site: cross-site\r\n"), Err(403)));
        assert!(matches!(parse("GET", "Upgrade: websocket\r\nSec-Fetch-Site: cross-site\r\n"), Err(403)));
        assert!(matches!(parse("POST", "Origin: null\r\nOrigin: http://app.kiri.local\r\n"), Err(400)));
        assert!(parse("GET", "Origin: null\r\nSec-Fetch-Site: cross-site\r\n").is_ok());
        assert!(parse("HEAD", "Origin: https://other.example\r\n").is_ok());
        assert!(parse("POST", "").is_ok());
        assert!(parse("POST", "Origin: http://APP.kiri.local:80\r\n").is_ok());
        assert!(parse("GET", "Upgrade: websocket\r\nOrigin: http://app.kiri.local\r\n").is_ok());
        assert!(parse("GET", "Upgrade: h2c, WebSocket\r\nOrigin: http://localhost:5173\r\nSec-Fetch-Site: cross-site\r\n").unwrap().upgrade);
        assert!(matches!(parse("GET", "Upgrade: h2c, WebSocket\r\nOrigin: https://evil.example\r\n"), Err(403)));
        assert!(super::same_origin("https://app.kiri.local:8443", "app.kiri.local:8443", "https"));
        assert!(super::same_origin("https://app.kiri.local", "app.kiri.local:443", "https"));
    }

    #[test]
    fn domains_allow_preflights_and_local_development_origins() {
        let parse = |method: &str, host: &str, origin: &str| {
            let head = format!("{method} / HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nSec-Fetch-Site: cross-site\r\n\r\n");
            super::request(head.as_bytes(), "http")
        };
        for origin in ["http://localhost:5173", "https://evil.example"] {
            assert!(parse("OPTIONS", "api.kiri.local", origin).is_ok());
        }
        assert!(parse("POST", "api.shop.kiri.local", "http://web.shop.kiri.local").is_ok());
        for origin in ["http://localhost:5173", "http://127.0.0.1", "http://[::1]:8080", "https://web.kiri.localhost", "http://api.kiri.local:8080"] {
            assert!(parse("POST", "api.kiri.local", origin).is_ok(), "{origin}");
        }
        for origin in ["https://evil.example", "null", "http://localhost:bad", "file://localhost", "http://web.kiri.local.."] {
            assert!(matches!(parse("POST", "api.kiri.local", origin), Err(403)), "{origin}");
        }
        assert!(super::same_origin("http://app.kiri.local.", "app.kiri.local", "http"));
        assert!(super::same_origin("https://app.kiri.local", "app.kiri.local.:443", "https"));
        assert!(!super::same_origin("http://app.kiri.local..", "app.kiri.local", "http"));
    }

    #[test]
    fn domains_forward_h2c_posts_as_http11() {
        for offer in ["h2c", "", "notwebsocket"] {
            let head = format!("POST / HTTP/1.1\r\nHost: app.kiri.local\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: {offer}\r\nHTTP2-Settings: abc\r\nContent-Length: 3\r\n\r\n");
            let req = super::request(head.as_bytes(), "http").unwrap();
            let mut guest = std::io::Cursor::new(Vec::new());
            assert!(super::begin_request(req, b"abc", &mut Vec::new(), &mut guest).unwrap().is_none());
            assert_eq!(guest.into_inner(), b"POST / HTTP/1.1\r\nHost: app.kiri.local\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc");
        }
    }

    // A handler watching its request context aborts on EOF. Wait for a
    // quiet socket before replying, then leave the response stream idle.
    fn slow_response(https: bool, post: bool) {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

        let timeout = Some(Duration::from_secs(3));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        tcp.set_read_timeout(timeout).unwrap();
        let (router, _) = listener.accept().unwrap();
        let (guest, mut backend) = UnixStream::pair().unwrap();
        let guest = std::fs::File::from(std::os::fd::OwnedFd::from(guest));
        let head = if post { "POST / HTTP/1.1\r\nContent-Length: 3" } else { "GET / HTTP/1.1" };
        let head = format!("{head}\r\nHost: localhost\r\n\r\n");
        let scheme = if https { "https" } else { "http" };
        let mut expected = super::request(head.as_bytes(), scheme).unwrap().head;
        let head_len = head.len();
        let start = move |mut client: &mut dyn super::ReadWrite, mut guest: std::fs::File| {
            let mut received = vec![0; head_len];
            client.read_exact(&mut received).unwrap();
            let req = super::request(&received, scheme).unwrap();
            let body = super::begin_request(req, &[], &mut client, &mut guest).unwrap();
            (body, guest)
        };
        let (mut client, pump): (Box<dyn super::ReadWrite>, _) = if https {
            let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
            let mut roots = RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let server = ServerConfig::builder().with_no_client_auth().with_single_cert(vec![cert.cert.into()], key.into()).unwrap();
            let config = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
            let conn = ClientConnection::new(config.into(), "localhost".try_into().unwrap()).unwrap();
            let mut tls = StreamOwned::new(ServerConnection::new(server.into()).unwrap(), router);
            (Box::new(StreamOwned::new(conn, tcp)), std::thread::spawn(move || {
                let (body, guest) = start(&mut tls, guest);
                super::pump_tls(tls, body, guest)
            }))
        } else {
            (Box::new(tcp), std::thread::spawn(move || {
                let mut router = router;
                let (body, guest) = start(&mut router, guest);
                super::pump_http(router, body, guest)
            }))
        };
        client.write_all(head.as_bytes()).unwrap();
        if post {
            expected.extend_from_slice(b"abc");
            client.write_all(b"abc").unwrap();
        }
        client.write_all(b"GET /second HTTP/1.1\r\n\r\n").unwrap();
        client.flush().unwrap();
        backend.set_read_timeout(timeout).unwrap();
        let mut received = vec![0; expected.len()];
        backend.read_exact(&mut received).unwrap();
        assert_eq!(received, expected);
        backend.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let result = backend.read(&mut [0]);
        assert!(matches!(result, Err(ref e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)), "{result:?}");
        let reply = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
        backend.write_all(reply).unwrap();
        let mut received = vec![0; reply.len()];
        client.read_exact(&mut received).unwrap();
        assert_eq!(received, reply);
        drop(client);
        backend.set_read_timeout(timeout).unwrap();
        assert_eq!(backend.read(&mut [0]).unwrap(), 0, "idle stream leaked after disconnect");
        pump.join().unwrap().unwrap();
    }

    #[test]
    fn domains_http_waits_for_slow_response() {
        slow_response(false, false);
        slow_response(false, true);
    }

    #[test]
    fn domains_https_waits_for_slow_response() {
        slow_response(true, false);
        slow_response(true, true);
    }

    #[test]
    fn domains_forward_one_request_even_when_pipelined() {
        const NEXT: &[u8] = b"POST / HTTP/1.1\r\nHost: app.kiri.local\r\nOrigin: null\r\n\r\n";
        for scheme in ["http", "https"] {
            for (method, framing, body) in [
                ("GET", "", ""),
                ("POST", "Content-Length: 3\r\n", "abc"),
                ("POST", "Transfer-Encoding: chunked\r\n", "3\r\nabc\r\n0\r\nX-Test: ok\r\n\r\n"),
            ] {
                let head = format!("{method} / HTTP/1.1\r\nHost: app.kiri.local\r\nConnection: keep-alive\r\n{framing}\r\n");
                let wire = [body.as_bytes(), NEXT].concat();
                for split in 0..=wire.len() {
                    let req = super::request(head.as_bytes(), scheme).unwrap();
                    let mut guest = std::io::Cursor::new(Vec::new());
                    if let Some(mut remaining) = super::begin_request(req, &wire[..split], &mut Vec::new(), &mut guest).unwrap() {
                        assert!(remaining.forward(&wire[split..], &mut guest).unwrap());
                    }
                    let sent = String::from_utf8(guest.into_inner()).unwrap();
                    assert_eq!(sent, format!("{method} / HTTP/1.1\r\nHost: app.kiri.local\r\n{framing}Connection: close\r\n\r\n{body}"));
                }
            }
        }
        for framing in ["Content-Length: 1\r\nTransfer-Encoding: chunked", "Content-Length: 2\r\nContent-Length: 3", "Transfer-Encoding : chunked"] {
            assert!(matches!(super::request(format!("POST / HTTP/1.1\r\nHost: app.kiri.local\r\n{framing}\r\n\r\n").as_bytes(), "http"), Err(400)));
        }
    }

    #[test]
    fn domains_release_upgrade_bytes_only_after_switching_protocols() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        for (status, switch) in [("200 OK", false), ("101 Switching Protocols", true)] {
            let (mut guest, mut backend) = UnixStream::pair().unwrap();
            let req = super::request(b"GET / HTTP/1.1\r\nHost: app.kiri.local\r\nUpgrade: websocket\r\n\r\n", "http").unwrap();
            let mut expected = req.head.clone();
            let reply = format!("HTTP/1.1 {status}\r\n\r\n");
            backend.write_all(reply.as_bytes()).unwrap();
            let mut client = Vec::new();
            let body = super::begin_request(req, b"next", &mut client, &mut guest).unwrap();
            assert_eq!(body.is_some(), switch);
            assert_eq!(client, reply.as_bytes());
            drop(guest);
            let mut received = Vec::new();
            backend.read_to_end(&mut received).unwrap();
            if switch {
                expected.extend_from_slice(b"next");
            }
            assert_eq!(received, expected);
        }
    }

    /// Back to the start: Kiri's routers return to 80 and 443 (or the
    /// environment's ports); a test copy's stop, unless the environment
    /// gives it ports, so it never takes 80 and 443 from Kiri.
    #[test]
    fn reset_puts_back_the_ports_a_start_would_use() {
        let none = |_: Kind| None;
        let env = |k: Kind| Some(if k == Kind::Http { 8080 } else { 8443 });
        let http_only = |k: Kind| (k == Kind::Http).then_some(8080);
        assert_eq!(default_ports(false, none), Some((80, 443)));
        assert_eq!(default_ports(false, env), Some((8080, 8443)));
        assert_eq!(default_ports(true, none), None, "a test copy starts no routers");
        assert_eq!(default_ports(true, env), Some((8080, 8443)));
        assert_eq!(default_ports(true, http_only), Some((8080, 443)), "as the daemon starts it");
        assert_eq!(default_ports(true, |k: Kind| (k == Kind::Https).then_some(8443)), None, "KIRI_HTTPS_PORT alone starts none");
    }

    /// The "no such container" page lists the running containers for this
    /// machine's own names only: a rebinding page's Host is its own domain.
    #[test]
    fn only_this_machines_names_get_the_container_list() {
        for local in ["localhost", "localhost:80", "localhost:65535", "nope.kiri.localhost", "NOPE.Kiri.Localhost:8080", "web.shop.kiri.local", "api.kiri.local:18780", "127.0.0.1", "127.0.0.1:80", "[::1]", "[::1]:1", "[::1]:443", "[::1]:65535", "anything.localhost."] {
            assert!(super::local_host(local), "{local}");
        }
        for foreign in [
            "",
            "rebind.example.com",
            "rebind.example.com:80",
            "kiri.localhost.example.com",
            "localhost.example.com",
            "192.168.1.10",
            "10.0.0.1:80",
            "[2001:db8::1]:80",
            "notlocalhost",
            "kiri.local.evil.io",
            "[::1]rebind.example.com",
            "[::1]:notaport",
            "[::1",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:+80",
            "[::1]:",
            "localhost:0",
            "localhost:65536",
            "localhost:+80",
            "localhost:",
            "localhost:abc",
        ] {
            assert!(!super::local_host(foreign), "{foreign}");
        }
    }

    fn t(label: Option<u16>, published: &[u16], exposed: &[u16]) -> Target {
        Target { ip: [0; 4], id: String::new(), label, published: published.to_vec(), exposed: exposed.to_vec() }
    }

    #[test]
    fn the_port_published_wins_over_the_ones_declared() {
        // `-p 8080:3000` on an image that declares 80.
        assert_eq!(candidates(&t(None, &[3000], &[80, 3000])), (vec![3000, 80], true));
        assert_eq!(candidates(&t(Some(9000), &[3000], &[80])), (vec![9000], true));
    }

    #[test]
    fn several_ports_put_web_ports_first_and_databases_last() {
        // rabbitmq:management with -P.
        let (c, sure) = candidates(&t(None, &[4369, 5671, 5672, 15671, 15672, 15691, 15692, 25672], &[]));
        assert!(!sure);
        assert_eq!(c[0], 15672);
        assert_eq!(&c[c.len() - 3..], &[4369, 5672, 25672]);
        // Declared 443 and 80: 80, not the lower-sorted one.
        assert_eq!(candidates(&t(None, &[], &[443, 80])).0[0], 80);
    }

    #[test]
    fn what_it_listens_on_decides_among_candidates() {
        assert_eq!(choose(&[80, 8080], Some(&[8080])), 8080);
        assert_eq!(choose(&[80, 8080], None), 80);
        // Nothing declared or published: the best port it listens on.
        assert_eq!(choose(&[], Some(&[5432, 8000])), 8000);
        assert_eq!(choose(&[], None), 80);
        // Listening elsewhere only: keep the first candidate.
        assert_eq!(choose(&[3000], Some(&[9229])), 3000);
    }

    #[test]
    fn parse_host_name_trims_trailing_dot_and_rejects_bad_ports() {
        assert_eq!(super::parse_host_name("web.kiri.local."), Some("web.kiri.local".into()));
        assert_eq!(super::parse_host_name("WEB.KIRI.LOCAL:8080"), Some("web.kiri.local".into()));
        assert_eq!(super::parse_host_name("[::1]:8080"), Some("::1".into()));
        for bad in ["", "web.kiri.local:0", "web.kiri.local:65536", "web.kiri.local:abc", "web.kiri.local:", "web.kiri.local:+80", "a:b:80", "[web.kiri.local]:80", "[localhost]", "web.kiri.local.."] {
            assert_eq!(super::parse_host_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn offline_set_and_reset_update_saved_ports_and_validate() {
        let dir = std::env::temp_dir().join(format!("kiri-domains-offline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("domains.json");
        let no_env = |_: Kind| None;

        let r1 = super::set_ports_offline_at(&path, Some(8080), None, no_env).unwrap();
        assert_eq!(r1["http"]["port"], 8080);
        assert_eq!(r1["https"]["port"], 443);
        assert_eq!(r1["http"]["running"], false);

        let r2 = super::set_ports_offline_at(&path, None, Some(8443), no_env).unwrap();
        assert_eq!(r2["http"]["port"], 8080);
        assert_eq!(r2["https"]["port"], 8443);

        assert_eq!(
            super::set_ports_offline_at(&path, Some(8443), None, no_env).unwrap_err(),
            "HTTP and HTTPS need different ports"
        );
        assert!(
            super::set_ports_offline_at(&path, Some(9000), None, |k| (k == Kind::Http).then_some(18080))
                .unwrap_err()
                .contains("KIRI_HTTP_PORT sets this port to 18080")
        );

        let reset = super::reset_offline_at(&path, no_env).unwrap();
        assert!(!path.exists());
        assert_eq!(reset["http"]["port"], 80);
        assert_eq!(reset["https"]["port"], 443);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ie(domain: &str, name: &str, project: Option<&str>) -> IndexEntry {
        IndexEntry {
            domain: domain.into(),
            name: name.into(),
            project: project.map(Into::into),
            service: project.map(|_| name.into()),
        }
    }

    #[test]
    fn index_html_with_nothing_says_so() {
        let html = index_html(&[], "http");
        assert!(html.contains("class=\"empty\"") && html.contains("No running containers."), "{html}");
    }

    #[test]
    fn index_html_groups_compose_and_standalone() {
        let html = index_html(
            &[
                ie("web.shop.kiri.local", "web", Some("shop")),
                ie("db.shop.kiri.local", "db", Some("shop")),
                ie("redis.kiri.local", "redis", None),
            ],
            "http",
        );
        assert_eq!(html.matches("<details open>").count(), 2);
        assert!(html.contains("<summary>shop <small>compose · 2</small></summary>"), "{html}");
        assert!(html.contains("<summary>Standalone <small>1</small></summary>"), "{html}");
        let (group, rest) = html.split_once("</details>").unwrap();
        assert!(group.contains("web.shop.kiri.local") && group.contains("db.shop.kiri.local") && !group.contains("redis"));
        assert!(rest.contains("<span class=\"name\">redis</span><a href=\"http://redis.kiri.local\">redis.kiri.local</a>"), "{rest}");
    }

    #[test]
    fn index_html_without_standalone_has_no_standalone_group() {
        assert!(!index_html(&[ie("web.shop.kiri.local", "web", Some("shop"))], "http").contains("Standalone"));
    }

    #[test]
    fn index_html_escapes_names() {
        let html = index_html(&[ie("x.kiri.local", "<script>", None), ie("y.kiri.local", "a", Some("<i>"))], "https");
        assert!(!html.contains("<script>") && !html.contains("<i>"), "{html}");
    }

    #[test]
    fn index_is_for_this_machine_by_address() {
        for yes in ["localhost", "LOCALHOST:8080", "127.0.0.1", "[::1]:80"] {
            assert!(index_host(yes), "{yes}");
        }
        for no in ["", "web.kiri.local", "foo.localhost", "rebind.example.com", "192.168.1.10", "localhost:0"] {
            assert!(!index_host(no), "{no}");
        }
    }

    #[test]
    fn index_page_is_not_a_not_found_page() {
        let html = index_page(&[ie("a.kiri.local", "a", None)], "http");
        assert!(html.contains("<title>Kiri · Running containers</title>") && html.contains("<h1>Kiri ") && html.contains("a.kiri.local"));
        assert!(html.contains("id=\"q\"") && html.contains("hidden>") && html.contains("e.key === \"/\""));
        assert!(!html.contains("No running container"));
    }

    #[test]
    fn not_found_page_includes_list_styles_and_respects_rebind_guard() {
        let entries = [ie("web.shop.kiri.local", "web", Some("shop"))];
        let local = super::not_found_page("missing.kiri.local", &entries, "http", true);
        assert!(local.contains("<style>") && local.contains("li { display:flex; gap:12px;") && local.contains(".name {"));
        assert!(local.contains("No running container for missing.kiri.local"));
        assert!(local.contains("web.shop.kiri.local"));

        let external = super::not_found_page("rebind.example.com", &entries, "http", false);
        assert!(external.contains("No running container for rebind.example.com"));
        assert!(!external.contains("web.shop.kiri.local"));
    }

    #[test]
    fn index_js_matches_compose_project_summary_for_custom_domain_services() {
        assert!(super::INDEX_JS.contains("g.querySelector(\"summary\")?.firstChild?.textContent"));
        assert!(super::INDEX_JS.contains("groupHit || li.textContent.toLowerCase().includes(t)"));
    }
}
