//! `kiri machine`: long-lived Linux machines, as OrbStack has. A machine is
//! a container that keeps running, from a distro image, with the host user's
//! uid inside (and passwordless sudo), and the homes folder (`/Users` on a
//! Mac, `/home` on Linux) at the same path as on the host. The user is named
//! as on the host, unless the image already has a user with that uid and a
//! home of its own outside the homes folder: that user is kept, as it is.
//! With `--home local` the user's home is a folder on the machine's own disk
//! instead (`local_home`), and the homes folder is still there beside it.
//! `kiri machine shell` opens a login shell in it. On Windows the commands
//! run as root in Kiri's WSL distro (crates/kiri/src/wsl.rs), so the
//! machine's user is root there.

use std::io;
use std::process::Command;

use serde_json::json;

use crate::client;

pub(crate) const LABEL: &str = "dev.kiri.machine";
pub(crate) const HOME_LABEL: &str = "dev.kiri.machine.home";

/// `kiri machine create NAME --distro ubuntu` picks one of these.
const DISTROS: [(&str, &str); 7] = [
    ("ubuntu", "ubuntu:24.04"),
    ("debian", "debian:trixie"),
    ("alpine", "alpine:3.22"),
    ("fedora", "fedora:42"),
    ("arch", "archlinux:latest"),
    ("rocky", "rockylinux:9"),
    ("opensuse", "opensuse/tumbleweed:latest"),
];

fn container(name: &str) -> String {
    format!("machine-{name}")
}

fn ok(r: io::Result<client::Response>) -> io::Result<client::Response> {
    let r = r?;
    if r.ok() { Ok(r) } else { Err(io::Error::other(r.error())) }
}

pub(crate) const USAGE: &str = "usage: kiri machine create NAME [--distro ubuntu|debian|alpine|fedora|arch|rocky|opensuse | --image IMAGE] [--systemd] [--home local|host]\n       kiri machine list [--json] | shell NAME [-- CMD...] | start | stop | restart | delete NAME";

/// True when `args` asks for `kiri machine`'s own help rather than passing
/// `--help` to a command inside `kiri machine shell NAME -- <cmd> --help`.
pub(crate) fn wants_help(args: &[String]) -> bool {
    if matches!(args.first().map(String::as_str), Some("help")) {
        return true;
    }
    let scan_end = if args.first().map(String::as_str) == Some("shell") {
        args.iter().position(|a| a == "--").unwrap_or(args.len())
    } else {
        args.len()
    };
    args[..scan_end].iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
}

fn validate_machine_name(name: &str) -> io::Result<()> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || name.starts_with('-') {
        return Err(io::Error::other("a machine name is letters, digits and dashes"));
    }
    Ok(())
}

fn validate_username(user: &str) -> io::Result<()> {
    if user.is_empty()
        || user == "."
        || user == ".."
        || user.starts_with('-')
        || user.contains(['/', ':', '\0'])
        || user.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(io::Error::other(format!("invalid machine user name: {user:?}")));
    }
    Ok(())
}

/// Checks that `machine-{name}` exists and is labeled as a Kiri machine,
/// returning its immutable container ID and inspect payload.
fn inspect_machine_with<Req>(name: &str, mut req: Req) -> io::Result<(String, serde_json::Value)>
where
    Req: FnMut(&str, &str, Option<&serde_json::Value>) -> io::Result<client::Response>,
{
    validate_machine_name(name)?;
    let r = req("GET", &format!("/containers/{}/json", container(name)), None)?;
    if r.status == 404 {
        return Err(io::Error::other(format!("no such machine: {name}")));
    }
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    let info: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
    if !info["Config"]["Labels"][LABEL].is_string() {
        return Err(io::Error::other(format!("no such machine: {name}")));
    }
    let id = info["Id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::Error::other(format!("machine {name} inspect response missing container id")))?
        .to_owned();
    Ok((id, info))
}

pub fn run(args: &[String]) -> io::Result<()> {
    if wants_help(args) {
        println!("{USAGE}");
        return Ok(());
    }
    if args.is_empty() {
        return Err(io::Error::other(USAGE));
    }
    // Validate `create` flags and machine names before asking the engine.
    let create_args = if args[0] == "create" { Some(parse_create_args(args)?) } else { None };
    let name = args.get(1).map(String::as_str).unwrap_or_default();
    let need_name = || {
        if name.is_empty() || name.starts_with('-') {
            Err(io::Error::other("name a machine"))
        } else {
            validate_machine_name(name)
        }
    };
    if matches!(args.first().map(String::as_str), Some("shell" | "start" | "stop" | "restart" | "delete" | "rm")) {
        need_name()?;
    }
    if !client::alive() {
        return Err(io::Error::other("kiri daemon is not running: open Kiri.app or run `kiri daemon`"));
    }
    match args.first().map(String::as_str) {
        Some("create") => {
            let ca = create_args.expect("parsed above");
            create(&ca.name, &ca.pick, ca.options)
        }
        Some("list" | "ls") => list(args.iter().any(|a| a == "--json")),
        Some("shell") => {
            let cmd: Vec<&str> = args.iter().position(|a| a == "--").map(|i| args[i + 1..].iter().map(String::as_str).collect()).unwrap_or_default();
            shell(name, &cmd)
        }
        Some(verb @ ("start" | "stop" | "restart")) => lifecycle_with(verb, name, client::request),
        Some("delete" | "rm") => {
            delete_with(name, client::request)?;
            println!("deleted machine {name}");
            Ok(())
        }
        _ => Err(io::Error::other(USAGE)),
    }
}

/// Parsed `kiri machine create` arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CreateArgs {
    name: String,
    pick: String,
    options: Options,
}

/// Where a new machine's user has its home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Home {
    /// The host user's own, in the homes folder (the default).
    Host,
    /// A folder on the machine's disk (`local_home`).
    Local,
}

/// How `kiri machine create` makes a machine, besides its name and image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Options {
    systemd: bool,
    home: Home,
}

fn parse_home_value(value: Option<&str>) -> io::Result<Home> {
    match value {
        Some("local") => Ok(Home::Local),
        Some("host") => Ok(Home::Host),
        Some(v) if !v.is_empty() && !v.starts_with('-') => Err(io::Error::other(format!("--home takes local or host, not {v:?}\n{USAGE}"))),
        _ => Err(io::Error::other(format!("--home needs a value: local or host\n{USAGE}"))),
    }
}

/// Parses `kiri machine create` arguments strictly so misspelled flags,
/// `--flag=value` syntax, missing values, unknown distros, and conflicting
/// `--distro` + `--image` fail clearly before touching the engine.
fn parse_create_args(args: &[String]) -> io::Result<CreateArgs> {
    let mut name: Option<String> = None;
    let mut distro: Option<String> = None;
    let mut image: Option<String> = None;
    let mut systemd = false;
    let mut home = Home::Host;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "--systemd" {
            systemd = true;
        } else if a == "--home" || a.starts_with("--home=") {
            let val = a.strip_prefix("--home=").or_else(|| it.next().map(String::as_str));
            home = parse_home_value(val)?;
        } else if a == "--distro" || a.starts_with("--distro=") {
            let val = a.strip_prefix("--distro=").or_else(|| it.next().map(String::as_str));
            let Some(v) = val.filter(|v| !v.is_empty() && !v.starts_with('-')) else {
                return Err(io::Error::other(format!("--distro needs a value\n{USAGE}")));
            };
            if !DISTROS.iter().any(|(d, _)| *d == v) {
                let choices = DISTROS.iter().map(|(d, _)| *d).collect::<Vec<_>>().join("|");
                return Err(io::Error::other(format!("unknown distro {v:?} (choose {choices}, or use --image)\n{USAGE}")));
            }
            distro = Some(v.to_owned());
        } else if a == "--image" || a.starts_with("--image=") {
            let val = a.strip_prefix("--image=").or_else(|| it.next().map(String::as_str));
            let Some(v) = val.filter(|v| !v.is_empty() && !v.starts_with('-')) else {
                return Err(io::Error::other(format!("--image needs a value\n{USAGE}")));
            };
            image = Some(v.to_owned());
        } else if a.starts_with('-') {
            return Err(io::Error::other(format!("unknown option {a:?}\n{USAGE}")));
        } else if name.is_none() {
            name = Some(a.clone());
        } else {
            return Err(io::Error::other(format!("unexpected argument {a:?}\n{USAGE}")));
        }
    }
    if distro.is_some() && image.is_some() {
        return Err(io::Error::other(format!("use either --distro or --image, not both\n{USAGE}")));
    }
    let name = name.ok_or_else(|| io::Error::other("name a machine"))?;
    let pick = image.or(distro).unwrap_or_else(|| "ubuntu".to_owned());
    Ok(CreateArgs { name, pick, options: Options { systemd, home } })
}

fn lifecycle_with<Req>(verb: &str, name: &str, mut req: Req) -> io::Result<()>
where
    Req: FnMut(&str, &str, Option<&serde_json::Value>) -> io::Result<client::Response>,
{
    let (id, _) = inspect_machine_with(name, &mut req)?;
    // Already running, or already stopped: Docker's 304, with no body, is done
    // (it printed an empty `kiri: ` and failed).
    let r = req("POST", &format!("/containers/{id}/{verb}"), None)?;
    if r.status == 404 {
        return Err(io::Error::other(format!("no such machine: {name}")));
    }
    if !r.ok() && r.status != 304 {
        return Err(io::Error::other(r.error()));
    }
    Ok(())
}

fn delete_with<Req>(name: &str, mut req: Req) -> io::Result<()>
where
    Req: FnMut(&str, &str, Option<&serde_json::Value>) -> io::Result<client::Response>,
{
    let (id, _) = inspect_machine_with(name, &mut req)?;
    let r = req("DELETE", &format!("/containers/{id}?force=1&v=1"), None)?;
    if r.status == 404 {
        return Err(io::Error::other(format!("no such machine: {name}")));
    }
    if !r.ok() {
        return Err(io::Error::other(r.error()));
    }
    Ok(())
}

/// Checks that `machine-{name}` exists, is a Kiri machine, and is running,
/// returning its immutable container ID and configured home mode.
fn ensure_machine_running_with<Req>(name: &str, mut req: Req) -> io::Result<(String, Home)>
where
    Req: FnMut(&str, &str, Option<&serde_json::Value>) -> io::Result<client::Response>,
{
    let (id, info) = inspect_machine_with(name, &mut req)?;
    if info["State"]["Running"].as_bool() != Some(true) {
        return Err(io::Error::other(format!("machine {name} is stopped: run `kiri machine start {name}`")));
    }
    let home_mode = if info["Config"]["Labels"][HOME_LABEL].as_str() == Some("local") {
        Home::Local
    } else {
        Home::Host
    };
    Ok((id, home_mode))
}

/// Quotes `s` as one POSIX shell word. Safe identifier/path words stay
/// unquoted so generated init scripts stay readable; anything with spaces,
/// quotes, or shell metacharacters is single-quoted.
fn sh_quote(s: &str) -> String {
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/')) {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// Escapes BRE pattern metacharacters and the `|` delimiter for `sed`.
fn sed_escape_pattern(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '.' | '[' | ']' | '*' | '^' | '$' | '|') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Escapes replacement metacharacters (`\`, `&`, `|`) for `sed`.
fn sed_escape_replacement(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '&' | '|') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The host's homes folder, mounted at the same path in every machine.
const HOMES: &str = if cfg!(target_os = "macos") { "/Users" } else { "/home" };

/// The host user's name, uid and gid. root is always `root`: under
/// `wsl -u root` (Windows) USER is not set, and a made-up name with uid 0
/// was a user no machine had ("unknown user user").
fn user() -> (String, u32, u32) {
    // SAFETY: getuid/getgid cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let name = if uid == 0 { "root".to_owned() } else { std::env::var("USER").ok().filter(|u| !u.is_empty()).unwrap_or_else(|| "user".to_owned()) };
    (name, uid, gid)
}

/// The user's home in the machine: under HOMES, as on the host; root's is /root.
fn home(user: &str) -> String {
    if user == "root" { "/root".to_owned() } else { format!("{HOMES}/{user}") }
}

/// The user's home with `--home local`: in the machine's writable layer, so
/// it is kept over stop, start and prune, and goes with `machine delete`.
/// Linux file names there keep their case, which a Mac's disk does not.
/// /home is free on a Mac; on a Linux host it is the host's, so the home is
/// in /var/home there, as on Fedora Atomic. root's is always /root.
fn local_home(user: &str) -> String {
    if user == "root" {
        "/root".to_owned()
    } else if HOMES == "/home" {
        format!("/var/home/{user}")
    } else {
        format!("/home/{user}")
    }
}

/// The part of the first command that gives `user` its local home, once the
/// user is settled. Safe to run on every start: refuses symlink destinations,
/// stages inside a private `mktemp -d` directory, assigns ownership to the
/// resolved container account's actual UID:GID, and publishes atomically.
fn local_home_script(user: &str, _uid: u32, _gid: u32) -> String {
    let home = local_home(user);
    let parent = home.rsplit_once('/').map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
    let q_user = sh_quote(user);
    let q_home = sh_quote(&home);
    let q_parent = sh_quote(parent);
    let pattern = sed_escape_pattern(user);
    let repl = sed_escape_replacement(&home);
    let sed_expr = sh_quote(&format!(r"s|^\({pattern}:[^:]*:[^:]*:[^:]*:[^:]*:\)[^:]*|\1{repl}|"));
    format!(
        r#"h=$(getent passwd {q_user} | cut -d: -f6)
case "$h" in {HOMES}|{HOMES}/*)
  usermod -d {q_home} {q_user} 2>/dev/null || sed -i {sed_expr} /etc/passwd
  h={q_home} ;;
esac
if [ "$h" = {q_home} ]; then
  if [ -L {q_parent} ] || [ -L {q_home} ]; then
    echo 'refusing symlink local home destination' >&2
    exit 1
  fi
  u_uid=$(id -u {q_user})
  u_gid=$(id -g {q_user})
  if [ ! -d {q_home} ]; then
    mkdir -p {q_parent}
    stage=$(mktemp -d {q_parent}/.kiri-home.XXXXXX)
    chmod 700 "$stage"
    if [ -d /etc/skel ]; then cp -a /etc/skel/. "$stage"/; fi
    chown -R "$u_uid:$u_gid" "$stage"
    mv "$stage" {q_home}
  elif [ "$(stat -c %u {q_home} 2>/dev/null || true)" != "$u_uid" ]; then
    chown "$u_uid:$u_gid" {q_home}
  fi
fi
"#
    )
}

/// A parsed image reference for `kiri machine create`: the full reference
/// passed to `/images/{ref}/json` and `POST /containers/create`, plus the
/// `fromImage` and `tag` query values for `POST /images/create` when pulling.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MachineImage {
    full: String,
    from_image: String,
    tag: String,
}

impl MachineImage {
    fn inspect_path(&self) -> String {
        format!("/images/{}/json", percent_encode_image_ref(&self.full))
    }

    fn pull_path(&self) -> String {
        format!("/images/create?fromImage={}&tag={}", urlish(&self.from_image), urlish(&self.tag))
    }
}

fn percent_encode_image_ref(reference: &str) -> String {
    urlish(reference)
}

fn parse_machine_image(pick: &str) -> MachineImage {
    let image = DISTROS.iter().find(|(d, _)| *d == pick).map_or(pick, |(_, i)| *i);
    if let Some((repo, digest)) = image.split_once('@').filter(|(_, d)| d.starts_with("sha256:")) {
        // Strip an optional `:tag` label before `@sha256:...` for `fromImage`,
        // keeping any registry `:port` before the last `/`.
        let from_image = match repo.rsplit_once(':') {
            Some((r, t)) if !t.contains('/') && !t.is_empty() => r,
            _ => repo,
        };
        return MachineImage {
            full: image.to_owned(),
            from_image: from_image.to_owned(),
            tag: digest.to_owned(),
        };
    }
    let (repo, tag) = match image.rsplit_once(':') {
        Some((r, t)) if !t.contains('/') && !t.is_empty() => (r, t),
        _ => (image, "latest"),
    };
    MachineImage {
        full: format!("{repo}:{tag}"),
        from_image: repo.to_owned(),
        tag: tag.to_owned(),
    }
}

/// Ensures `image` is present in the daemon's image store, matching
/// `docker run --pull=missing`: probes `GET /images/{ref}/json` first and only
/// pulls via `POST /images/create` on `404`. Returns `Ok(true)` if it pulled,
/// or `Ok(false)` if the image was already local.
fn ensure_machine_image_with<F, P>(image: &MachineImage, mut req: F, mut on_pull: P) -> io::Result<bool>
where
    F: FnMut(&str, &str, Option<&serde_json::Value>) -> io::Result<client::Response>,
    P: FnMut(&str),
{
    let probe = req("GET", &image.inspect_path(), None)?;
    if probe.status == 200 {
        return Ok(false);
    }
    if probe.status != 404 {
        return Err(io::Error::other(probe.error()));
    }
    on_pull(&image.full);
    let pulled = ok(req("POST", &image.pull_path(), None))?;
    if let Some(e) = String::from_utf8_lossy(&pulled.body)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .find_map(|v| v["error"].as_str().map(str::to_owned))
    {
        return Err(io::Error::other(e));
    }
    Ok(true)
}

fn create_body_for(name: &str, image: &str, user: &str, uid: u32, gid: u32, Options { systemd, home: at }: Options) -> serde_json::Value {
    let local = at == Home::Local && user != "root";
    let home = if local { local_home(user) } else { home(user) };
    let q_user = sh_quote(user);
    let q_home = sh_quote(&home);
    // Always pass `-H` to BusyBox `adduser` so it never creates the home
    // directory ahead of `local_home_script`'s symlink guard and private
    // `mktemp -d` staging (or touches the host homes folder in host mode).
    let no_home = " -H";
    let local_step = if local { local_home_script(user, uid, gid) } else { String::new() };
    // The host user, made once; every distro has one of these tools. An
    // image user that already has the uid keeps its name and home when that
    // home is a folder of its own outside HOMES (a machine brought over from
    // OrbStack: its configs point there). Otherwise it is renamed to the host
    // user: Ubuntu's `ubuntu` is 1000, the first user's uid on most Linux
    // hosts, and its /home/ubuntu is under the host's /home there. The
    // sudoers line names whoever has the uid, and is written last:
    // `create_with` waits for it.
    let init = format!(
        r#"set -e
if ! id -u {q_user} >/dev/null 2>&1; then
  old=$(getent passwd {uid} | cut -d: -f1)
  oldhome=$(getent passwd {uid} | cut -d: -f6)
  case "$oldhome" in /|{HOMES}|{HOMES}/*) oldhome= ;; esac
  if [ -z "$old" ] || [ -z "$oldhome" ] || [ ! -d "$oldhome" ]; then
    getent group {gid} >/dev/null 2>&1 || groupadd -g {gid} {q_user} 2>/dev/null || addgroup -g {gid} {q_user} 2>/dev/null || true
    g=$(getent group {gid} | cut -d: -f1)
    {{ [ -n "$old" ] && usermod -l {q_user} -d {q_home} "$old" 2>/dev/null; }} || useradd -o -M -u {uid} -g "${{g:-{gid}}}" -d {q_home} -s /bin/sh {q_user} 2>/dev/null || adduser -D{no_home} -u {uid} -G "${{g:-{q_user}}}" -h {q_home} {q_user} 2>/dev/null || true
  fi
fi
{local_step}u={q_user}
id -u {q_user} >/dev/null 2>&1 || u=$(getent passwd {uid} | cut -d: -f1)
[ -n "$u" ] || u={q_user}
mkdir -p /etc/sudoers.d && printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$u" > /etc/sudoers.d/kiri && chmod 440 /etc/sudoers.d/kiri
# Slim images have no sudo: fetch it once, in the background.
command -v sudo >/dev/null 2>&1 || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sudo || apk add -q sudo || dnf -y -q install sudo || pacman -Sy --noconfirm sudo || zypper -n -q in sudo) >/dev/null 2>&1 &
{tail}"#,
        tail = if systemd {
            // A full init: systemd as PID 1 (installed first if the image lacks it).
            // `wait || true` so an offline or failed background `sudo` install
            // does not trip `set -e` and kill PID 1 before systemd starts.
            "wait || true\nfor i in /lib/systemd/systemd /usr/lib/systemd/systemd; do [ -x $i ] && exec $i; done\n(apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq systemd systemd-sysv dbus || dnf -y -q install systemd || pacman -Sy --noconfirm systemd || zypper -n -q in systemd) >/dev/null 2>&1 || true\nfor i in /lib/systemd/systemd /usr/lib/systemd/systemd; do [ -x $i ] && exec $i; done\necho 'no systemd for this distro' >&2; exit 1"
        } else {
            "trap 'exit 0' TERM INT\nwhile :; do sleep 3600 & wait $!; done"
        }
    );
    let mut labels = json!({LABEL: name});
    if local {
        labels[HOME_LABEL] = "local".into();
    }
    let mut body = json!({
        "Image": image,
        "Cmd": ["/bin/sh", "-c", init],
        "Hostname": name,
        "Labels": labels,
        "HostConfig": {
            "Binds": [format!("{HOMES}:{HOMES}")],
            "RestartPolicy": {"Name": "unless-stopped"},
            "CapAdd": ["NET_ADMIN", "SYS_PTRACE"],
        },
    });
    if systemd {
        // systemd needs its own cgroup tree, tmpfs /run and /tmp (with exec so
        // scripts and helpers in /tmp and /run can run instead of inheriting
        // Docker's default noexec tmpfs flag), and stops on SIGRTMIN+3.
        body["StopSignal"] = "SIGRTMIN+3".into();
        body["Env"] = json!(["container=docker"]);
        body["HostConfig"]["Privileged"] = true.into();
        body["HostConfig"]["Tmpfs"] = json!({"/run": "exec", "/run/lock": "", "/tmp": "exec"});
    }
    body
}

/// Decodes Docker's multiplexed container log frames (or plain text) into a
/// compact tail snippet for diagnostics when machine setup fails.
fn decode_log_tail(raw: &[u8]) -> String {
    let mut text = String::new();
    let mut i = 0;
    let mut framed = false;
    while i + 8 <= raw.len() && matches!(raw[i], 0 | 1 | 2) && raw[i + 1..i + 4] == [0, 0, 0] {
        let n = u32::from_be_bytes([raw[i + 4], raw[i + 5], raw[i + 6], raw[i + 7]]) as usize;
        if i + 8 + n > raw.len() {
            break;
        }
        framed = true;
        text.push_str(&String::from_utf8_lossy(&raw[i + 8..i + 8 + n]));
        i += 8 + n;
    }
    let raw_s = if framed { text } else { String::from_utf8_lossy(raw).into_owned() };
    let lines: Vec<&str> = raw_s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let tail_start = lines.len().saturating_sub(5);
    lines[tail_start..].join(" | ")
}

fn create_with<Req, Exec, OnPull>(
    name: &str,
    pick: &str,
    options: Options,
    (user, uid, gid): (&str, u32, u32),
    mut req: Req,
    mut exec: Exec,
    on_pull: OnPull,
) -> io::Result<String>
where
    Req: FnMut(&str, &str, Option<&serde_json::Value>) -> io::Result<client::Response>,
    Exec: FnMut(&str, &[&str]) -> io::Result<(i64, String)>,
    OnPull: FnMut(&str),
{
    validate_machine_name(name)?;
    validate_username(user)?;
    let image = parse_machine_image(pick);
    ensure_machine_image_with(&image, &mut req, on_pull)?;
    let body = create_body_for(name, &image.full, user, uid, gid, options);
    let cname = container(name);
    let created = ok(req("POST", &format!("/containers/create?name={cname}"), Some(&body)))?;
    // Retain the immutable container ID from create so start, exec, log
    // collection, and cleanup on failure never act on a different container
    // that reused the name.
    let target = serde_json::from_slice::<serde_json::Value>(&created.body)
        .ok()
        .and_then(|v| v["Id"].as_str().filter(|s| !s.is_empty()).map(str::to_owned))
        .ok_or_else(|| io::Error::other(format!("machine {name} create response missing container id")))?;
    // Capture recent init logs and delete the half-created container by its
    // immutable ID if start or user setup fails, reporting any cleanup error.
    let cleanup = |req: &mut Req, fetch_logs: bool| -> (String, String) {
        let log_note = if fetch_logs {
            req("GET", &format!("/containers/{target}/logs?stdout=1&stderr=1&tail=20"), None)
                .ok()
                .filter(|r| r.ok())
                .map(|r| decode_log_tail(&r.body))
                .filter(|s| !s.is_empty())
                .map(|s| format!(" (container log: {s})"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let cleanup_note = match req("DELETE", &format!("/containers/{target}?force=1&v=1"), None) {
            Ok(r) if r.ok() || r.status == 404 => " (removed incomplete machine)".to_owned(),
            Ok(r) => format!(" (failed to remove incomplete machine: {})", r.error()),
            Err(e) => format!(" (failed to remove incomplete machine: {e})"),
        };
        (log_note, cleanup_note)
    };
    if let Err(e) = ok(req("POST", &format!("/containers/{target}/start"), None)) {
        let (_, cleanup_note) = cleanup(&mut req, false);
        return Err(io::Error::new(e.kind(), format!("{e}{cleanup_note}")));
    }
    // The user is made by the machine's own first command: wait for it, or
    // a `machine shell` straight after was "unknown user" (seen on Fedora).
    // Its sudoers line is written once the user is settled, and names it:
    // the host user, or the image's own user with the uid (create_body_for).
    let wait = "for i in $(seq 300); do [ -s /etc/sudoers.d/kiri ] && id -u \"$(cut -d' ' -f1 /etc/sudoers.d/kiri)\" >/dev/null 2>&1 && exit 0; sleep 0.1; done; exit 1";
    // A command that could not be run in it at all says why on its output.
    let (code, said) = match exec(&target, &["sh", "-c", wait]) {
        Ok(res) => res,
        Err(e) => {
            let (log_note, cleanup_note) = cleanup(&mut req, true);
            return Err(io::Error::new(e.kind(), format!("machine {name} failed setup: no command could run in it: {e}{log_note}{cleanup_note}")));
        }
    };
    if code != 0 {
        let (log_note, cleanup_note) = cleanup(&mut req, true);
        let why = match said.trim() {
            "" => String::new(),
            s => format!(": {s}"),
        };
        return Err(io::Error::other(format!("machine {name} failed setup: the user {user} could not be added to it{why}{log_note}{cleanup_note}")));
    }
    Ok(image.full)
}

fn create(name: &str, pick: &str, options: Options) -> io::Result<()> {
    let (user, uid, gid) = user();
    let image = create_with(name, pick, options, (&user, uid, gid), client::request, client::exec, |img| println!("pulling {img}…"))?;
    println!("machine {name} ({image}) is running: kiri machine shell {name}");
    Ok(())
}

fn list(json: bool) -> io::Result<()> {
    let filters = format!("{{\"label\":[\"{LABEL}\"]}}");
    let rows = client::get(&format!("/containers/json?all=1&filters={}", urlish(&filters)))?;
    if json {
        println!("{}", list_json(&rows));
        return Ok(());
    }
    println!("{:<16} {:<28} {}", "NAME", "IMAGE", "STATE");
    for c in rows.as_array().into_iter().flatten() {
        println!("{:<16} {:<28} {}", c["Labels"][LABEL].as_str().unwrap_or("?"), c["Image"].as_str().unwrap_or(""), c["Status"].as_str().unwrap_or(""));
    }
    Ok(())
}

/// `kiri machine list --json`: each machine's name, image, state (Docker's
/// `running`, `exited`…) and status (`Up 2 hours`…).
fn list_json(rows: &serde_json::Value) -> serde_json::Value {
    rows.as_array()
        .into_iter()
        .flatten()
        .map(|c| json!({"name": c["Labels"][LABEL], "image": c["Image"], "state": c["State"], "status": c["Status"]}))
        .collect()
}

fn urlish(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Who `kiri machine shell` runs as, with which HOME, and where: the host
/// user, or the image's own user with the host uid that the machine kept
/// (create_body_for), from the passwd line `getent` gave in the machine
/// (empty when it could not be read: then the host user, as made). It starts
/// in the same directory as on the host when that is under HOMES, else in
/// the user's home; the host home itself is the machine user's home when
/// that is elsewhere.
fn shell_user(passwd: &str, host_user: &str, cwd: Option<&std::path::Path>) -> (String, String, String) {
    shell_user_for(passwd, host_user, cwd, Home::Host)
}

fn shell_user_for(passwd: &str, host_user: &str, cwd: Option<&std::path::Path>, mode: Home) -> (String, String, String) {
    let host_home = home(host_user);
    let fallback_home = if mode == Home::Local { local_home(host_user) } else { host_home.clone() };
    let f: Vec<&str> = passwd.lines().next().unwrap_or_default().trim().split(':').collect();
    let (user, home) = match f.as_slice() {
        [name, _, _, _, _, dir, ..] if !name.is_empty() && dir.starts_with('/') => ((*name).to_owned(), (*dir).to_owned()),
        _ => (host_user.to_owned(), fallback_home),
    };
    let cwd = match cwd.filter(|d| d.starts_with(HOMES)) {
        Some(d) if d != std::path::Path::new(&host_home) || home == host_home => d.display().to_string(),
        _ => home.clone(),
    };
    (user, home, cwd)
}

const CWD_OK_MARKER: &str = "__KIRI_CWD_OK__";

/// One-shot shell probe inside a running machine: reads the passwd entry for
/// `host_user` (or `uid`) and checks whether `candidate_cwd` exists inside the
/// machine's mount namespace so `docker exec -w` never fails on an unmounted
/// or symlinked host directory.
fn shell_probe_script(host_user: &str, uid: u32, candidate_cwd: Option<&std::path::Path>) -> String {
    let q_user = sh_quote(host_user);
    let mut s = format!("getent passwd {q_user} || getent passwd {uid}");
    if let Some(dir) = candidate_cwd.and_then(|d| d.to_str()) {
        let q_dir = sh_quote(dir);
        s.push_str(&format!("; [ -d {q_dir} ] && echo {CWD_OK_MARKER} || true"));
    }
    s
}

/// Splits `shell_probe_script`'s output into `(passwd_line, cwd_exists)`.
fn parse_shell_probe(output: &str) -> (&str, bool) {
    let mut passwd = "";
    let mut cwd_ok = false;
    for line in output.lines().map(str::trim) {
        if line == CWD_OK_MARKER {
            cwd_ok = true;
        } else if passwd.is_empty() && !line.is_empty() {
            passwd = line;
        }
    }
    (passwd, cwd_ok)
}

/// Like `shell_user`, but falls back to `home` when `cwd` did not exist inside
/// the machine (for example, a host symlink pointing outside `HOMES`), and
/// honors the persisted `Home` mode when the probe fails so `--home local`
/// never silently falls back to the host's shared home.
fn shell_user_from_probe_for(probe_output: &str, host_user: &str, cwd: Option<&std::path::Path>, mode: Home) -> (String, String, String) {
    let (passwd, cwd_ok) = parse_shell_probe(probe_output);
    shell_user_for(passwd, host_user, if cwd_ok { cwd } else { None }, mode)
}

#[cfg(test)]
fn shell_user_from_probe(probe_output: &str, host_user: &str, cwd: Option<&std::path::Path>) -> (String, String, String) {
    shell_user_from_probe_for(probe_output, host_user, cwd, Home::Host)
}

fn shell_exec_args(tty: bool, user: &str, home: &str, cwd: &str, target: &str, cmd: &[&str]) -> Vec<String> {
    let mut args = vec![
        "exec".to_owned(),
        if tty { "-it" } else { "-i" }.to_owned(),
        "-u".to_owned(),
        user.to_owned(),
        "-w".to_owned(),
        cwd.to_owned(),
        "-e".to_owned(),
        format!("HOME={home}"),
        "-e".to_owned(),
        format!("USER={user}"),
        "-e".to_owned(),
        format!("LOGNAME={user}"),
        target.to_owned(),
    ];
    if cmd.is_empty() {
        // bash when the distro has it, else its sh.
        args.extend(["sh", "-c", "exec $(command -v bash || command -v sh) -l"].into_iter().map(str::to_owned));
    } else {
        args.extend(cmd.iter().map(|s| (*s).to_owned()));
    }
    args
}

/// A login shell as the machine's user (shell_user). The docker CLI handles
/// the terminal.
fn shell(name: &str, cmd: &[&str]) -> io::Result<()> {
    let (id, home_mode) = ensure_machine_running_with(name, client::request)?;
    let docker = client::docker_cli().ok_or_else(|| io::Error::other("no docker CLI found (Kiri.app bundles one)"))?;
    let (host_user, uid, _) = user();
    let host_cwd = std::env::current_dir().ok();
    let candidate_cwd = host_cwd.as_deref().filter(|d| d.starts_with(HOMES));
    let probe_script = shell_probe_script(&host_user, uid, candidate_cwd);
    let probe = client::exec(&id, &["sh", "-c", &probe_script])
        .ok()
        .filter(|(code, _)| *code == 0)
        .map(|(_, out)| out)
        .unwrap_or_default();
    let (user, home, cwd) = shell_user_from_probe_for(&probe, &host_user, host_cwd.as_deref(), home_mode);
    let mut c = Command::new(docker);
    // The engine the other machine commands use (client::socket(), so
    // KIRI_SOCKET too), as `kiri exec` does, not a docker context: with
    // `--context kiri`, a second Kiri's machines (or any, once that context
    // was removed or pointed elsewhere) were "No such container".
    c.env("DOCKER_HOST", format!("unix://{}", client::socket()?.display())).env_remove("DOCKER_CONTEXT");
    // SAFETY: isatty has no preconditions.
    let tty = unsafe { libc::isatty(0) } == 1;
    c.args(shell_exec_args(tty, &user, &home, &cwd, &id, cmd));
    let status = c.status()?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Options = Options { systemd: false, home: Home::Host };
    const SYSTEMD: Options = Options { systemd: true, home: Home::Host };
    const LOCAL: Options = Options { systemd: false, home: Home::Local };

    fn resp(status: u16, body: &[u8]) -> client::Response {
        client::Response { status, body: body.to_vec() }
    }

    #[test]
    fn parse_machine_image_handles_distros_tags_ports_and_digests() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let cases = [
            ("ubuntu", "ubuntu:24.04", "ubuntu", "24.04", "/images/ubuntu%3A24.04/json", "/images/create?fromImage=ubuntu&tag=24.04"),
            (
                "opensuse",
                "opensuse/tumbleweed:latest",
                "opensuse/tumbleweed",
                "latest",
                "/images/opensuse%2Ftumbleweed%3Alatest/json",
                "/images/create?fromImage=opensuse%2Ftumbleweed&tag=latest",
            ),
            ("pmb-copy", "pmb-copy:latest", "pmb-copy", "latest", "/images/pmb-copy%3Alatest/json", "/images/create?fromImage=pmb-copy&tag=latest"),
            ("pmb-copy:latest", "pmb-copy:latest", "pmb-copy", "latest", "/images/pmb-copy%3Alatest/json", "/images/create?fromImage=pmb-copy&tag=latest"),
            (
                "ghcr.io/org/devbox:1",
                "ghcr.io/org/devbox:1",
                "ghcr.io/org/devbox",
                "1",
                "/images/ghcr.io%2Forg%2Fdevbox%3A1/json",
                "/images/create?fromImage=ghcr.io%2Forg%2Fdevbox&tag=1",
            ),
            (
                "localhost:5000/pmb:latest",
                "localhost:5000/pmb:latest",
                "localhost:5000/pmb",
                "latest",
                "/images/localhost%3A5000%2Fpmb%3Alatest/json",
                "/images/create?fromImage=localhost%3A5000%2Fpmb&tag=latest",
            ),
            (
                "localhost:5000/pmb",
                "localhost:5000/pmb:latest",
                "localhost:5000/pmb",
                "latest",
                "/images/localhost%3A5000%2Fpmb%3Alatest/json",
                "/images/create?fromImage=localhost%3A5000%2Fpmb&tag=latest",
            ),
        ];
        for (pick, full, from, tag, inspect, pull) in cases {
            let parsed = parse_machine_image(pick);
            assert_eq!(parsed.full, full, "{pick}");
            assert_eq!(parsed.from_image, from, "{pick}");
            assert_eq!(parsed.tag, tag, "{pick}");
            assert_eq!(parsed.inspect_path(), inspect, "{pick}");
            assert_eq!(parsed.pull_path(), pull, "{pick}");
            assert!(kiri_image::Reference::parse(&parsed.full).is_ok(), "{pick}");
        }

        // Digest references: bare repo@sha256:..., tag+digest, and registry:port@sha256:...
        let digest_cases = [
            (format!("org/box@{digest}"), "org/box"),
            (format!("ghcr.io/org/box:v1@{digest}"), "ghcr.io/org/box"),
            (format!("localhost:5000/org/box@{digest}"), "localhost:5000/org/box"),
        ];
        for (pick, expected_from) in digest_cases {
            let parsed = parse_machine_image(&pick);
            assert_eq!(parsed.full, pick);
            assert_eq!(parsed.from_image, expected_from);
            assert_eq!(parsed.tag, digest);
            assert_eq!(parsed.inspect_path(), format!("/images/{}/json", urlish(&pick)));
            assert_eq!(parsed.pull_path(), format!("/images/create?fromImage={}&tag={}", urlish(expected_from), urlish(&digest)));
            assert!(kiri_image::Reference::parse(&parsed.full).is_ok(), "{pick}");
            // Matches daemon/api.rs `pull()` reconstruction for `sha256:` tags.
            let daemon_pull_name = format!("{}@{}", parsed.from_image, parsed.tag);
            assert!(kiri_image::Reference::parse(&daemon_pull_name).is_ok(), "{daemon_pull_name}");
        }
    }

    #[test]
    fn local_image_skips_pull_and_creates_container_immediately() {
        let digest = format!("sha256:{}", "b".repeat(64));
        let digest_ref = format!("org/box@{digest}");
        let digest_inspect = format!("/images/{}/json", urlish(&digest_ref));
        for (pick, expected_image, expected_inspect) in [
            ("pmb-copy:latest", "pmb-copy:latest", "/images/pmb-copy%3Alatest/json"),
            ("pmb-copy", "pmb-copy:latest", "/images/pmb-copy%3Alatest/json"),
            ("ghcr.io/org/devbox:1", "ghcr.io/org/devbox:1", "/images/ghcr.io%2Forg%2Fdevbox%3A1/json"),
            ("localhost:5000/pmb:latest", "localhost:5000/pmb:latest", "/images/localhost%3A5000%2Fpmb%3Alatest/json"),
            (digest_ref.as_str(), digest_ref.as_str(), digest_inspect.as_str()),
        ] {
            let mut calls: Vec<(String, String, Option<serde_json::Value>)> = Vec::new();
            let mut pulled_notices: Vec<String> = Vec::new();
            let created_image = create_with(
                "devbox",
                pick,
                SYSTEMD,
                ("alice", 1000, 1000),
                |method, path, body| {
                    calls.push((method.to_owned(), path.to_owned(), body.cloned()));
                    match (method, path) {
                        ("GET", p) if p == expected_inspect => Ok(resp(200, br#"{"Id":"sha256:local"}"#)),
                        ("POST", "/containers/create?name=machine-devbox") => Ok(resp(201, br#"{"Id":"c1"}"#)),
                        ("POST", "/containers/c1/start") => Ok(resp(204, b"")),
                        other => panic!("unexpected daemon call for {pick}: {other:?}"),
                    }
                },
                |cid, _| {
                    assert_eq!(cid, "c1");
                    Ok((0, String::new()))
                },
                |img| pulled_notices.push(img.to_owned()),
            )
            .unwrap();

            assert_eq!(created_image, expected_image);
            assert!(pulled_notices.is_empty(), "must not announce pulling when image is local: {pick}");
            assert!(!calls.iter().any(|(m, p, _)| m == "POST" && p.starts_with("/images/create")), "must skip /images/create: {calls:?}");
            assert_eq!(calls.len(), 3, "{calls:?}");
            assert_eq!((calls[0].0.as_str(), calls[0].1.as_str()), ("GET", expected_inspect));
            assert_eq!((calls[1].0.as_str(), calls[1].1.as_str()), ("POST", "/containers/create?name=machine-devbox"));
            let create_body = calls[1].2.as_ref().unwrap();
            assert_eq!(create_body["Image"], expected_image);
            assert_eq!(create_body["HostConfig"]["Tmpfs"], json!({"/run": "exec", "/run/lock": "", "/tmp": "exec"}));
            assert_eq!((calls[2].0.as_str(), calls[2].1.as_str()), ("POST", "/containers/c1/start"));
        }
    }

    #[test]
    fn missing_image_pulls_on_404_and_surfaces_errors() {
        // 1. 404 -> pulls via POST /images/create and creates container.
        let image = parse_machine_image("ghcr.io/org/devbox:1");
        let mut calls = Vec::new();
        let mut pulled_notices = Vec::new();
        let pulled = ensure_machine_image_with(
            &image,
            |method, path, _| {
                calls.push((method.to_owned(), path.to_owned()));
                match (method, path) {
                    ("GET", "/images/ghcr.io%2Forg%2Fdevbox%3A1/json") => Ok(resp(404, br#"{"message":"No such image"}"#)),
                    ("POST", "/images/create?fromImage=ghcr.io%2Forg%2Fdevbox&tag=1") => {
                        Ok(resp(200, b"{\"status\":\"Pulling from org/devbox\"}\n{\"status\":\"Status: Downloaded newer image\"}\n"))
                    }
                    other => panic!("unexpected call: {other:?}"),
                }
            },
            |img| pulled_notices.push(img.to_owned()),
        )
        .unwrap();
        assert!(pulled);
        assert_eq!(pulled_notices, vec!["ghcr.io/org/devbox:1"]);
        assert_eq!(
            calls,
            vec![
                ("GET".to_owned(), "/images/ghcr.io%2Forg%2Fdevbox%3A1/json".to_owned()),
                ("POST".to_owned(), "/images/create?fromImage=ghcr.io%2Forg%2Fdevbox&tag=1".to_owned()),
            ]
        );

        // 2. Pull stream JSON error is surfaced.
        let err = ensure_machine_image_with(
            &image,
            |method, _, _| match method {
                "GET" => Ok(resp(404, br#"{"message":"No such image"}"#)),
                "POST" => Ok(resp(200, b"{\"status\":\"Pulling\"}\n{\"error\":\"pull access denied for ghcr.io/org/devbox\"}\n")),
                _ => unreachable!(),
            },
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "pull access denied for ghcr.io/org/devbox");

        // 3. Non-2xx pull HTTP error is surfaced.
        let err = ensure_machine_image_with(
            &image,
            |method, _, _| match method {
                "GET" => Ok(resp(404, br#"{"message":"No such image"}"#)),
                "POST" => Ok(resp(400, br#"{"message":"invalid image reference"}"#)),
                _ => unreachable!(),
            },
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "invalid image reference");

        // 4. Transport error on GET fails immediately without pulling.
        let mut pull_called = false;
        let err = ensure_machine_image_with(
            &image,
            |method, _, _| {
                assert_eq!(method, "GET");
                Err(io::Error::new(io::ErrorKind::ConnectionRefused, "daemon gone"))
            },
            |_| pull_called = true,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(!pull_called);

        // 5. Unexpected non-404 status on GET fails without attempting to pull.
        let err = ensure_machine_image_with(
            &image,
            |method, _, _| {
                assert_eq!(method, "GET");
                Ok(resp(500, br#"{"message":"image store unreadable"}"#))
            },
            |_| pull_called = true,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "image store unreadable");
        assert!(!pull_called);
    }

    #[test]
    fn systemd_create_body_sets_exec_tmpfs_and_systemd_options() {
        let sd = create_body_for("dev", "ubuntu:24.04", "alice", 1000, 1000, SYSTEMD);
        assert_eq!(sd["Image"], "ubuntu:24.04");
        assert_eq!(sd["Hostname"], "dev");
        assert_eq!(sd["Labels"], json!({LABEL: "dev"}));
        assert_eq!(sd["StopSignal"], "SIGRTMIN+3");
        assert_eq!(sd["Env"], json!(["container=docker"]));
        assert_eq!(sd["HostConfig"]["Privileged"], true);
        assert_eq!(sd["HostConfig"]["Tmpfs"], json!({"/run": "exec", "/run/lock": "", "/tmp": "exec"}));
        assert_eq!(sd["HostConfig"]["Binds"], json!([format!("{HOMES}:{HOMES}")]));
        assert_eq!(sd["HostConfig"]["CapAdd"], json!(["NET_ADMIN", "SYS_PTRACE"]));
        assert!(sd["Cmd"][2].as_str().unwrap().contains("/lib/systemd/systemd"));

        let plain = create_body_for("dev", "ubuntu:24.04", "alice", 1000, 1000, PLAIN);
        assert!(plain["StopSignal"].is_null());
        assert!(plain["Env"].is_null());
        assert!(plain["HostConfig"]["Privileged"].is_null());
        assert!(plain["HostConfig"]["Tmpfs"].is_null());
        assert!(plain["Cmd"][2].as_str().unwrap().contains("sleep 3600"));
    }

    #[test]
    fn init_keeps_an_image_user_with_the_uid_and_a_home_outside_homes() {
        let init = create_body_for("dev", "pmb:latest", "alice", 502, 20, PLAIN)["Cmd"][2].as_str().unwrap().to_owned();
        // An image user with the uid is looked at before anything is made,
        // and its home only counts when it is a folder outside HOMES.
        let keep = init.find("oldhome=$(getent passwd 502 | cut -d: -f6)").expect(&init);
        assert!(init.contains(&format!("case \"$oldhome\" in /|{HOMES}|{HOMES}/*) oldhome= ;; esac")), "{init}");
        let rename = init.find("usermod -l alice -d").expect(&init);
        let group = init.find("groupadd -g 20 alice").expect(&init);
        assert!(keep < group && group < rename, "{init}");
        assert!(init.contains(r#"if [ -z "$old" ] || [ -z "$oldhome" ] || [ ! -d "$oldhome" ]; then"#), "{init}");
        // sudo for whoever has the uid, written last: create_with waits for it.
        assert!(init.contains("id -u alice >/dev/null 2>&1 || u=$(getent passwd 502 | cut -d: -f1)"), "{init}");
        assert!(init.contains(r#"printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$u" > /etc/sudoers.d/kiri"#), "{init}");
        assert!(init.find("/etc/sudoers.d/kiri").unwrap() > rename, "{init}");
    }

    #[test]
    fn home_option_takes_local_or_host_only() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        assert_eq!(parse_create_args(&s(&["create", "dev"])).unwrap().options.home, Home::Host);
        assert_eq!(parse_create_args(&s(&["create", "dev", "--home", "host"])).unwrap().options.home, Home::Host);
        assert_eq!(parse_create_args(&s(&["create", "dev", "--home", "local", "--systemd"])).unwrap().options.home, Home::Local);
        assert_eq!(parse_create_args(&s(&["create", "dev", "--distro", "alpine", "--home=local"])).unwrap().options.home, Home::Local);
        for (args, why) in [
            (&["create", "dev", "--home", "/srv/me"][..], "--home takes local or host, not \"/srv/me\""),
            (&["create", "dev", "--home=Local"], "--home takes local or host, not \"Local\""),
            (&["create", "dev", "--home"], "--home needs a value: local or host"),
            (&["create", "dev", "--home="], "--home needs a value: local or host"),
            (&["create", "dev", "--home", "--systemd"], "--home needs a value: local or host"),
        ] {
            let e = parse_create_args(&s(args)).unwrap_err().to_string();
            assert!(e.starts_with(why) && e.contains(USAGE), "{args:?}: {e}");
        }
        assert!(USAGE.contains("[--home local|host]"));
        assert!(run(&s(&["create", "dev", "--home", "nowhere"])).unwrap_err().to_string().starts_with("--home takes local or host"), "said before the engine is asked");
    }

    #[test]
    fn init_gives_a_local_home_on_the_machines_disk() {
        let body = create_body_for("dev", "alpine:3.22", "al.ice", 1000, 1001, LOCAL);
        let init = body["Cmd"][2].as_str().unwrap();
        let home = if cfg!(target_os = "macos") { "/home/al.ice" } else { "/var/home/al.ice" };
        assert_eq!(local_home("al.ice"), home);
        assert!(!home.starts_with(&format!("{HOMES}/")), "not in the folder that is the host's");
        assert_eq!(body["Labels"][HOME_LABEL], "local");
        // The homes folder stays mounted.
        assert_eq!(body["HostConfig"]["Binds"], json!([format!("{HOMES}:{HOMES}")]));
        // Every way a user is made names the local home, and BusyBox adduser
        // always takes `-H` plus a group name (`${g:-al.ice}`) so local_home_script
        // performs the symlink check and private mktemp staging for Alpine too.
        assert!(init.contains(&format!("usermod -l al.ice -d {home} \"$old\"")), "{init}");
        assert!(init.contains(&format!("-d {home} -s /bin/sh al.ice")), "{init}");
        assert!(init.contains("adduser -D -H -u 1000 -G \"${g:-al.ice}\""), "{init}");
        assert!(!init.contains(&format!(" {HOMES}/al.ice")), "{init}");
        // Staged privately with mktemp -d, chowned to resolved id -u/id -g, and moved atomically.
        let make = init.find(&format!("if [ \"$h\" = {home} ]; then")).expect(init);
        let sym_guard = init.find(&format!("[ -L {home} ]")).expect(init);
        let skel = init.find("cp -a /etc/skel/. \"$stage\"/").expect(init);
        let owner = init.find("chown -R \"$u_uid:$u_gid\" \"$stage\"").expect(init);
        let place = init.find(&format!("mv \"$stage\" {home}")).expect(init);
        assert!(make < sym_guard && sym_guard < skel && skel < owner && owner < place && place < init.find("/etc/sudoers.d").unwrap(), "{init}");
        // An image user of that very name whose home is in the homes folder.
        assert!(init.contains(&format!("case \"$h\" in {HOMES}|{HOMES}/*)")) && init.contains(r"^\(al\.ice:"), "{init}");

        // Without it nothing of this is in the script, and root's home is /root either way.
        let host = create_body_for("dev", "alpine:3.22", "al.ice", 1000, 1001, PLAIN)["Cmd"][2].as_str().unwrap().to_owned();
        assert!(host.contains("adduser -D -H -u 1000 -G \"${g:-al.ice}\"") && !host.contains(home) && !host.contains("skel"), "{host}");
        assert_eq!(local_home("root"), "/root");
        assert_eq!(create_body_for("dev", "alpine:3.22", "root", 0, 0, LOCAL), create_body_for("dev", "alpine:3.22", "root", 0, 0, PLAIN));
    }

    /// The step itself, run by a real shell on a fake root: `getent`, `id`, and
    /// `usermod` are stand-ins, and every path is moved under the root.
    #[test]
    fn local_home_step_is_safe_to_run_again() {
        let root = std::env::temp_dir().join(format!("kiri-machine-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("etc/skel")).unwrap();
        std::fs::write(root.join("etc/skel/.profile"), "from skel\n").unwrap();
        let at = root.to_str().unwrap();
        // SAFETY: getuid/getgid cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let home = root.join(local_home("alice").trim_start_matches('/'));
        let parent = home.parent().unwrap();
        let real_parent = local_home("alice").rsplit_once('/').map_or("/", |(p, _)| p).to_owned();
        let run_raw = |passwd_home: &str| {
            let step = local_home_script("alice", uid, gid)
                .replace(&real_parent, parent.to_str().unwrap())
                .replace("/etc/", &format!("{at}/etc/"));
            let script = format!(
                "set -e\ngetent() {{ echo 'alice:x:{uid}:{gid}::{passwd_home}:/bin/sh'; }}\nid() {{ [ \"$1\" = -u ] && echo {uid} || echo {gid}; }}\nusermod() {{ echo \"usermod $*\"; }}\n{step}echo done"
            );
            Command::new("/bin/sh").args(["-c", &script]).output().unwrap()
        };
        let run = |passwd_home: &str| {
            let out = run_raw(passwd_home);
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        // Kept elsewhere: not touched, nothing made.
        assert_eq!(run("/srv/alice"), "done\n");
        assert!(!home.exists());
        // Fresh local home is created atomically from skel.
        assert_eq!(run(home.to_str().unwrap()), "done\n");
        assert_eq!(std::fs::read_to_string(home.join(".profile")).unwrap(), "from skel\n");
        // The next start keeps what is there.
        std::fs::write(home.join(".profile"), "mine\n").unwrap();
        std::fs::write(home.join("work"), "kept").unwrap();
        assert_eq!(run(home.to_str().unwrap()), "done\n");
        assert_eq!(std::fs::read_to_string(home.join(".profile")).unwrap(), "mine\n");
        assert!(home.join("work").exists());
        // The image's own `alice`, at home in the homes folder: pointed here.
        assert_eq!(run(&format!("{HOMES}/alice")), format!("usermod -d {} alice\ndone\n", home.display()));
        // Symlinked local home destination is refused.
        std::fs::remove_dir_all(&home).unwrap();
        let escape = root.join("escape");
        std::fs::create_dir_all(&escape).unwrap();
        std::os::unix::fs::symlink(&escape, &home).unwrap();
        let bad = run_raw(home.to_str().unwrap());
        assert!(!bad.status.success(), "symlinked local home must be refused");
        assert!(String::from_utf8_lossy(&bad.stderr).contains("refusing symlink"), "{}", String::from_utf8_lossy(&bad.stderr));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn create_says_why_no_command_runs_in_the_machine() {
        let with = |result: fn() -> io::Result<(i64, String)>| {
            create_with(
                "devbox",
                "ubuntu",
                PLAIN,
                ("alice", 1000, 1000),
                |_, path, _| {
                    if path.contains("/logs?") {
                        Ok(resp(200, b""))
                    } else if path.starts_with("/containers/create") {
                        Ok(resp(200, br#"{"Id":"cid1"}"#))
                    } else {
                        Ok(resp(200, b"{}"))
                    }
                },
                |_, _| result(),
                |_| {},
            )
            .unwrap_err()
            .to_string()
        };
        assert_eq!(with(|| Ok((1, String::new()))), "machine devbox failed setup: the user alice could not be added to it (removed incomplete machine)");
        assert_eq!(
            with(|| Ok((126, "exec in c1: open the container's pid namespace: Permission denied (os error 13)\n".into()))),
            "machine devbox failed setup: the user alice could not be added to it: exec in c1: open the container's pid namespace: Permission denied (os error 13) (removed incomplete machine)"
        );
        assert_eq!(with(|| Err(io::Error::other("no such container"))), "machine devbox failed setup: no command could run in it: no such container (removed incomplete machine)");
    }

    #[test]
    fn parse_create_args_supports_equals_and_rejects_bad_flags() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        assert_eq!(
            parse_create_args(&s(&["create", "dev", "--distro=alpine", "--home=local", "--systemd"])).unwrap(),
            CreateArgs { name: "dev".into(), pick: "alpine".into(), options: Options { systemd: true, home: Home::Local } }
        );
        assert_eq!(
            parse_create_args(&s(&["create", "--image=ghcr.io/org/box:1", "dev"])).unwrap(),
            CreateArgs { name: "dev".into(), pick: "ghcr.io/org/box:1".into(), options: PLAIN }
        );
        for (args, needle) in [
            (&["create", "dev", "--disto", "alpine"][..], "unknown option \"--disto\""),
            (&["create", "dev", "--hom", "local"], "unknown option \"--hom\""),
            (&["create", "dev", "--distro"], "--distro needs a value"),
            (&["create", "dev", "--distro="], "--distro needs a value"),
            (&["create", "dev", "--distro", "--systemd"], "--distro needs a value"),
            (&["create", "dev", "--distro", "gentoo"], "unknown distro \"gentoo\""),
            (&["create", "dev", "--image"], "--image needs a value"),
            (&["create", "dev", "--image="], "--image needs a value"),
            (&["create", "dev", "--distro", "alpine", "--image", "ubuntu:24.04"], "use either --distro or --image, not both"),
            (&["create", "dev", "extra"], "unexpected argument \"extra\""),
            (&["create", "--systemd"], "name a machine"),
        ] {
            let e = parse_create_args(&s(args)).unwrap_err().to_string();
            assert!(e.contains(needle), "{args:?}: {e}");
        }
        // Invalid flags fail before checking if the daemon is running.
        assert!(run(&s(&["create", "dev", "--disto", "alpine"])).unwrap_err().to_string().contains("unknown option \"--disto\""));
    }

    #[test]
    fn systemd_init_survives_offline_sudo_install() {
        let init = create_body_for("dev", "ubuntu:24.04", "alice", 1000, 1000, SYSTEMD)["Cmd"][2].as_str().unwrap().to_owned();
        assert!(init.contains("\nwait || true\n"), "offline sudo install failure must not kill PID 1 under set -e: {init}");
        assert!(init.contains(") >/dev/null 2>&1 || true\nfor i in /lib/systemd/systemd"), "{init}");
    }

    #[test]
    fn create_with_cleans_up_orphan_container_on_start_or_setup_failure() {
        // 1. Start failure deletes the created container by its immutable ID.
        let mut calls = Vec::new();
        let err = create_with(
            "devbox",
            "ubuntu",
            PLAIN,
            ("alice", 1000, 1000),
            |method, path, _| {
                calls.push((method.to_owned(), path.to_owned()));
                match (method, path) {
                    ("GET", _) => Ok(resp(200, b"{}")),
                    ("POST", "/containers/create?name=machine-devbox") => Ok(resp(201, br#"{"Id":"immutable-c1"}"#)),
                    ("POST", "/containers/immutable-c1/start") => Ok(resp(500, br#"{"message":"start failed"}"#)),
                    ("DELETE", "/containers/immutable-c1?force=1&v=1") => Ok(resp(204, b"")),
                    other => panic!("unexpected call: {other:?}"),
                }
            },
            |_, _| panic!("exec must not be called when start fails"),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "start failed (removed incomplete machine)");
        assert!(calls.contains(&("DELETE".to_owned(), "/containers/immutable-c1?force=1&v=1".to_owned())), "{calls:?}");

        // 2. Setup wait failure collects container logs and deletes by immutable ID,
        //    reporting any cleanup failure explicitly.
        let mut calls = Vec::new();
        let err = create_with(
            "devbox",
            "ubuntu",
            PLAIN,
            ("alice", 1000, 1000),
            |method, path, _| {
                calls.push((method.to_owned(), path.to_owned()));
                match (method, path) {
                    ("POST", "/containers/create?name=machine-devbox") => Ok(resp(201, br#"{"Id":"immutable-c2"}"#)),
                    ("GET", p) if p.contains("/logs?") => Ok(resp(200, b"init stderr line\n")),
                    ("DELETE", "/containers/immutable-c2?force=1&v=1") => Ok(resp(500, br#"{"message":"busy"}"#)),
                    _ => Ok(resp(200, b"{}")),
                }
            },
            |cid, _| {
                assert_eq!(cid, "immutable-c2");
                Ok((1, "timed out".into()))
            },
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(err.to_string().contains("init stderr line"), "{err}");
        assert!(err.to_string().contains("failed to remove incomplete machine: busy"), "{err}");
        assert!(calls.contains(&("DELETE".to_owned(), "/containers/immutable-c2?force=1&v=1".to_owned())), "{calls:?}");
    }

    #[test]
    fn shell_quoting_protects_special_usernames_and_paths() {
        assert_eq!(sh_quote("al.ice"), "al.ice");
        assert_eq!(sh_quote("john doe"), "'john doe'");
        assert_eq!(sh_quote("a'b;id"), r"'a'\''b;id'");
        let init = create_body_for("dev", "alpine:3.22", "o'neil;id", 1000, 1000, LOCAL)["Cmd"][2].as_str().unwrap().to_owned();
        assert!(init.contains(r"id -u 'o'\''neil;id'"), "{init}");
        assert!(init.contains(r"u='o'\''neil;id'"), "{init}");
        let probe = shell_probe_script("o'neil;id", 1000, Some(std::path::Path::new("/Users/o'neil/my dir")));
        assert!(probe.contains(r"getent passwd 'o'\''neil;id' || getent passwd 1000"));
        assert!(probe.contains(r"[ -d '/Users/o'\''neil/my dir' ]"));
        // Dangerous usernames are rejected before container creation.
        assert!(validate_username("../root").is_err());
        assert!(validate_username("a:b").is_err());
        assert!(validate_username("-dash").is_err());
        assert!(validate_username("al.ice").is_ok());
    }

    #[test]
    fn shell_exec_args_passes_user_and_logname() {
        let args = shell_exec_args(false, "alice", "/home/alice", "/home/alice/src", "cid123", &["id"]);
        assert!(args.windows(2).any(|w| w == ["-u", "alice"]), "{args:?}");
        assert!(args.windows(2).any(|w| w == ["-e", "HOME=/home/alice"]), "{args:?}");
        assert!(args.windows(2).any(|w| w == ["-e", "USER=alice"]), "{args:?}");
        assert!(args.windows(2).any(|w| w == ["-e", "LOGNAME=alice"]), "{args:?}");
        assert!(args.windows(2).any(|w| w == ["-w", "/home/alice/src"]), "{args:?}");
        assert!(args.contains(&"cid123".to_owned()), "{args:?}");
    }

    #[test]
    fn machine_state_and_lifecycle_return_clear_errors() {
        let labeled_running = br#"{"Id":"cid123","State":{"Running":true},"Config":{"Labels":{"dev.kiri.machine":"dev","dev.kiri.machine.home":"local"}}}"#;
        let labeled_stopped = br#"{"Id":"cid123","State":{"Running":false},"Config":{"Labels":{"dev.kiri.machine":"dev"}}}"#;
        let labeled_no_id = br#"{"State":{"Running":true},"Config":{"Labels":{"dev.kiri.machine":"dev"}}}"#;
        let unlabeled = br#"{"Id":"cid123","State":{"Running":true},"Config":{"Labels":{}}}"#;

        assert_eq!(
            ensure_machine_running_with("ghost", |_, _, _| Ok(resp(404, br#"{"message":"No such container"}"#))).unwrap_err().to_string(),
            "no such machine: ghost"
        );
        assert_eq!(
            ensure_machine_running_with("dev", |_, _, _| Ok(resp(200, unlabeled))).unwrap_err().to_string(),
            "no such machine: dev"
        );
        assert!(
            ensure_machine_running_with("dev", |_, _, _| Ok(resp(200, labeled_no_id)))
                .unwrap_err()
                .to_string()
                .contains("missing container id")
        );
        assert_eq!(
            ensure_machine_running_with("dev", |_, _, _| Ok(resp(200, labeled_stopped))).unwrap_err().to_string(),
            "machine dev is stopped: run `kiri machine start dev`"
        );
        assert_eq!(
            ensure_machine_running_with("dev", |_, _, _| Ok(resp(200, labeled_running))).unwrap(),
            ("cid123".to_owned(), Home::Local)
        );
        assert_eq!(
            lifecycle_with("start", "ghost", |_, _, _| Ok(resp(404, br#"{"message":"No such container"}"#))).unwrap_err().to_string(),
            "no such machine: ghost"
        );
        assert_eq!(
            lifecycle_with("stop", "../escape", |_, _, _| panic!("invalid name must fail before request")).unwrap_err().to_string(),
            "a machine name is letters, digits and dashes"
        );
        let mut stop_path = String::new();
        lifecycle_with("stop", "dev", |m, p, _| {
            if m == "GET" {
                Ok(resp(200, labeled_running))
            } else {
                stop_path = p.to_owned();
                Ok(resp(304, b""))
            }
        })
        .unwrap();
        assert_eq!(stop_path, "/containers/cid123/stop", "lifecycle must act on immutable container ID");
        let mut delete_path = String::new();
        delete_with("dev", |m, p, _| {
            if m == "GET" {
                Ok(resp(200, labeled_running))
            } else {
                delete_path = p.to_owned();
                Ok(resp(204, b""))
            }
        })
        .unwrap();
        assert_eq!(delete_path, "/containers/cid123?force=1&v=1", "delete must act on immutable container ID");
        assert_eq!(
            delete_with("dev", |_, _, _| Ok(resp(200, unlabeled))).unwrap_err().to_string(),
            "no such machine: dev"
        );
        assert_eq!(
            delete_with("ghost", |_, _, _| Ok(resp(404, br#"{"message":"No such container"}"#))).unwrap_err().to_string(),
            "no such machine: ghost"
        );
    }

    #[test]
    fn shell_probe_falls_back_to_home_when_cwd_missing_in_machine() {
        use std::path::Path;
        let host = format!("{HOMES}/alice");
        let proj = format!("{HOMES}/alice/link-to-nowhere");
        let local = local_home("alice");
        let passwd = format!("alice:x:502:20::{host}:/bin/bash");
        // Directory exists inside machine: keep cwd.
        let with_dir = format!("{passwd}\n{CWD_OK_MARKER}\n");
        assert_eq!(shell_user_from_probe(&with_dir, "alice", Some(Path::new(&proj))), ("alice".into(), host.clone(), proj.clone()));
        // Directory missing inside machine: fall back cleanly to home.
        assert_eq!(shell_user_from_probe(&passwd, "alice", Some(Path::new(&proj))), ("alice".into(), host.clone(), host.clone()));
        // Failed probe on a `--home local` machine falls back to local_home, never host home.
        assert_eq!(
            shell_user_from_probe_for("", "alice", Some(Path::new(&host)), Home::Local),
            ("alice".into(), local.clone(), local)
        );
    }

    #[test]
    fn create_with_waits_for_the_sudoers_line_and_its_user() {
        let mut waited = String::new();
        create_with(
            "devbox",
            "ubuntu",
            PLAIN,
            ("alice", 1000, 1000),
            |_, path, _| {
                if path.starts_with("/containers/create") {
                    Ok(resp(200, br#"{"Id":"cid1"}"#))
                } else {
                    Ok(resp(200, b"{}"))
                }
            },
            |_, cmd| {
                waited = cmd.join(" ");
                Ok((0, String::new()))
            },
            |_| {},
        )
        .unwrap();
        assert!(waited.contains(r#"[ -s /etc/sudoers.d/kiri ] && id -u "$(cut -d' ' -f1 /etc/sudoers.d/kiri)""#), "{waited}");
    }

    #[test]
    fn shell_user_runs_as_whoever_the_machine_has_with_its_home() {
        use std::path::Path;
        let host = format!("{HOMES}/alice");
        let proj = format!("{HOMES}/alice/src");
        // The host user, as made: home and cwd as before.
        let made = format!("alice:x:502:20::{host}:/bin/bash\r\n");
        assert_eq!(shell_user(&made, "alice", Some(Path::new(&proj))), ("alice".into(), host.clone(), proj.clone()));
        assert_eq!(shell_user(&made, "alice", Some(Path::new(&host))), ("alice".into(), host.clone(), host.clone()));
        assert_eq!(shell_user(&made, "alice", Some(Path::new("/opt"))), ("alice".into(), host.clone(), host.clone()));
        // An image's own user, kept: its name and home; the host home maps to
        // that home, other folders under HOMES stay where they are.
        let kept = "dev:x:502:502::/home/dev:/bin/sh\r\n";
        assert_eq!(shell_user(kept, "alice", Some(Path::new(&host))), ("dev".into(), "/home/dev".into(), "/home/dev".into()));
        assert_eq!(shell_user(kept, "alice", Some(Path::new(&proj))), ("dev".into(), "/home/dev".into(), proj.clone()));
        assert_eq!(shell_user(kept, "alice", None), ("dev".into(), "/home/dev".into(), "/home/dev".into()));
        // A home on the machine's disk (`--home local`), the same way.
        let local = local_home("alice");
        let made = format!("alice:x:502:20::{local}:/bin/sh\r\n");
        assert_eq!(shell_user(&made, "alice", Some(Path::new(&host))), ("alice".into(), local.clone(), local.clone()));
        assert_eq!(shell_user(&made, "alice", Some(Path::new(&proj))), ("alice".into(), local.clone(), proj.clone()));
        // Nothing read (a stopped machine) or nonsense: the host user, as made.
        for bad in ["", "garbage", "x:x:1:1::relative:/bin/sh", ":x:1:1::/h:/bin/sh"] {
            assert_eq!(shell_user(bad, "alice", None), ("alice".into(), host.clone(), host.clone()), "{bad:?}");
        }
        assert_eq!(shell_user("root:x:0:0:root:/root:/bin/sh", "root", None), ("root".into(), "/root".into(), "/root".into()));
    }

    #[test]
    fn create_with_rejects_invalid_names_before_talking_to_daemon() {
        for bad in ["", "-leading", "bad_name!", "with space"] {
            let err = create_with(
                bad,
                "ubuntu",
                PLAIN,
                ("alice", 1000, 1000),
                |_, _, _| panic!("daemon must not be called for invalid name {bad:?}"),
                |_, _| panic!("exec must not be called"),
                |_| panic!("pull must not be called"),
            )
            .unwrap_err();
            assert_eq!(err.to_string(), "a machine name is letters, digits and dashes");
        }
    }

    #[test]
    fn wants_help_stops_at_double_dash_for_shell_commands() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        assert!(super::wants_help(&s(&["--help"])));
        assert!(super::wants_help(&s(&["-h"])));
        assert!(super::wants_help(&s(&["help"])));
        assert!(super::wants_help(&s(&["create", "--help"])));
        assert!(super::wants_help(&s(&["shell", "--help"])));
        assert!(super::wants_help(&s(&["shell", "dev", "-h"])));
        assert!(!super::wants_help(&s(&["shell", "dev", "--", "ls", "--help"])));
        assert!(!super::wants_help(&s(&["shell", "dev", "--", "-h"])));
        assert!(!super::wants_help(&s(&[])));
    }

    #[test]
    fn list_json_has_each_machines_name_image_and_state() {
        let rows = json!([{"Labels": {(super::LABEL): "dev"}, "Image": "ubuntu:24.04", "State": "running", "Status": "Up 2 hours"}]);
        assert_eq!(super::list_json(&rows), json!([{"name": "dev", "image": "ubuntu:24.04", "state": "running", "status": "Up 2 hours"}]));
        assert_eq!(super::list_json(&json!([])), json!([]));
    }
}
