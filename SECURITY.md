# Security

Kiri runs a virtual machine on macOS, containers that can be privileged, and a local
certificate authority. Vulnerabilities in these components can affect the host.

## Reporting a vulnerability

Do not open a public issue. Use GitHub's private vulnerability reporting on this
repository (Security › Report a vulnerability).

Include:

- a description of the vulnerability and its impact
- steps to reproduce it
- the Kiri version (Kiri › About in the app) and the operating system
- on macOS, the output of `kiri vm status`

You should receive a reply within a few days, and a fix or a plan after the issue is
confirmed. Reporters are credited in the release notes unless they ask not to be.

## Supported versions

Security fixes are released in the latest version only. Update Kiri before you
report a vulnerability.

## Scope

- Escape from a container or the VM to the host (macOS, Windows or Linux), including
  through either macOS VM backend and its virtual devices.
- The Docker API socket, and the CRI and containerd socket (`cri.sock`).
- Isolation between containers and networks, including `--internal` networks and
  `enable_icc=false`.
- Bypasses of `KIRI_HOST_LOOPBACK=off`.
- The HTTP and HTTPS router, DNS, and the certificate authority. Its certificates are
  limited to `kiri.local` and `kiri.localhost` names.
- Access to stored registry credentials and plugin secrets.
- The installer, `kiri setup` and automatic updates.

## Documented access

The following access is by design:

- On Linux, members of the `kiri` group have root-equivalent access, as with the
  `docker` group.
- A container with access to the Docker API socket can create privileged containers,
  as with Docker.
- Host paths passed in API requests (such as bind-mount sources and `POST /kiri/build`
  contexts) are resolved on the engine's host, as with `dockerd`; Forge reads build
  paths under the calling user's UID and falls back when a client's mount namespace
  sees a different folder.
- By default, containers can reach services on the Mac's loopback interface through
  `host.docker.internal`. Set `KIRI_HOST_LOOPBACK=off` in the daemon's environment to
  disable this.

See [docs/features.md](docs/features.md#resource-limits-and-isolation) for container
isolation details.
