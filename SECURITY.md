# Security

Kiri runs a virtual machine, containers that can be privileged, and a local
certificate authority on your computer (macOS, Windows or Linux), so security
reports matter a lot.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability
reporting on this repository (Security → Report a vulnerability).

Include what you found, how to reproduce it, and the Kiri version
(Kiri → About in the app). You should get a reply within a few days,
and a fix or a plan once the issue is confirmed. Reporters are credited in
the release notes unless they prefer not to be.

## Supported versions

Security fixes go into the latest release. Kiri updates itself, so please
update before reporting.

## In scope

- Escaping a container or the VM to the host (the Mac, Windows or the Linux
  machine).
- The daemon socket, the HTTP/HTTPS router, DNS, and the certificate
  authority (it is limited to `kiri.local` and `kiri.localhost` names).
- The installer, `kiri setup` and auto-update.

## What that means in practice

Kiri is a single-user desktop tool, and it trusts the account it runs in the
way Docker trusts a login: **whoever can open the daemon socket can drive the
engine.** That is `~/.kiri/run/docker.sock` on macOS and `/run/kiri/docker.sock`
on Linux, served to members of the `kiri` group. From there they can start and
remove containers, mount host folders, pull with saved registry credentials,
move the data directory, and trust the local certificate authority. A local
process that can already act as that user is not a boundary crossing, and we
do not treat it as a vulnerability.

What is a boundary, and is what we want reports about:

- **A container reaching the host.** The daemon tells callers apart by how they
  arrived (`daemon/caller.rs`): a container's own socket may only wake the
  engine (`daemon/api.rs`, `CONTAINER_MAY`), while the host socket may do
everything. A container that gets more than that, or that reaches a host file
the user did not share, is a bug.
- **The VM.** Containers run inside a Linux VM, and its kernel is the wall. A
  `--privileged` container, or one given `SYS_ADMIN`, is meant to be able to
do inside that VM what root does on a normal machine, including mounting the
  folders the user chose to share with it. Reports should show a way past the
  VM, not a privileged container using its privileges.
- **Anything reachable without the account.** The daemon socket is the trust
  boundary, so network listeners, the DNS resolver, the certificate authority
  and anything a browser or another machine can reach are all in scope, as are
  the installer and the update feed.

## What is not a vulnerability

- A container running malicious code, or an image that does something on
  purpose: running what you asked it to run is the product.
- A `--privileged` container, `--cap-add=SYS_ADMIN`, or `--pid=host` inside the
  guest doing privileged things.
- A host account that is already compromised, or another process running as the
  same user choosing to use the daemon socket.
- `KIRI_UPDATE_URL`, `KIRI_FORGE_BIN` and similar environment overrides being
  pointed somewhere: they are documented, explicit opt-ins for a machine's
  owner and IT, not attacker-reachable input.

If a report needs one of those as its first step, say so: it is still worth
reading, but it decides how it is rated.
