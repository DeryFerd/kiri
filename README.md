<div align="center">
<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="brand/logo/kiri-logo-on-dark.svg">
    <img src="brand/logo/kiri-logo-on-light.svg" alt="Kiri" width="260">
  </picture>
</h1>
<p>A container engine written in Rust implementing the Docker Engine API (1.48) and, on Linux, the Kubernetes CRI v1, for macOS, Windows and Linux.</p>
<p align="center">
  <a href="https://github.com/libracoder/kiri/actions/workflows/ui-tests.yml?query=branch%3Amain"><img src="https://img.shields.io/github/actions/workflow/status/libracoder/kiri/ui-tests.yml?branch=main&style=for-the-badge&label=CI" alt="CI status"></a>
  <a href="https://github.com/libracoder/kiri/releases/latest"><img src="https://img.shields.io/github/v/release/libracoder/kiri?style=for-the-badge&label=release&color=2f6feb" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=for-the-badge" alt="Apache 2.0 License"></a>
  <a href="https://discord.gg/K5A8wuqcC"><img src="https://img.shields.io/badge/Discord-Join%20Us-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Discord"></a>
  <a href="crates/kiri/src/ui/lang"><img src="https://img.shields.io/badge/languages-42-2ea043?style=for-the-badge" alt="42 languages"></a>
</p>
<p align="center">
  <strong>
    <a href="#install">Install</a> ·
    <a href="https://docs.runkiri.com">Docs</a> ·
    <a href="docs/features.md">Features</a> ·
    <a href="https://runkiri.com/releases/">Download</a> ·
    <a href="SECURITY.md">Security</a> ·
    <a href="README.zh-CN.md">简体中文</a>
  </strong>
</p>
<p align="center">
  <img src="docs/images/kiri-window.png" alt="The Kiri 0.3.4 window with nine sample containers, showing their state, ports, local domains and size" width="900">
</p>
</div>

---

> **Latest release: Kiri 0.3.4.** Adds GPU passthrough (beta) on macOS, Windows and Linux, FSEvents-cached macOS bind mounts with persistent ownership, opt-in nested virtualization (`/dev/kvm`), built-in `docker-credential-osxkeychain`, and Docker Engine API 1.48. See the [release post](https://runkiri.com/blog/posts/kiri-0-3-4/), [release notes](docs/releases/0.3.4.md) and [downloads](https://github.com/libracoder/kiri/releases/tag/v0.3.4).

This README describes `main`. Items marked **(unreleased)** are merged on `main` but are not part of 0.3.4.

## What Kiri is

Kiri is a container engine written in Rust. It implements the Docker Engine API (1.48, minimum 1.24) and, on Linux, the Kubernetes CRI v1. It has its own container runtime, image store, build engine (Kiri Forge) and, on macOS, its own virtual machine monitor. It does not use `dockerd`, `containerd`, `runc` or a per-container shim.

Components:

- **Daemon (`crates/kiri`)**: serves the Docker Engine API, the CRI v1 socket (`cri.sock`), local domain routing (`*.kiri.local`) and the desktop application (42 languages).
- **Container runtime (`crates/kiri-init`)**: a static Rust binary (under 1 MB) that creates and supervises containers directly.
- **Image store (`crates/kiri-image`)**: host-side registry client, blob store and image index, stored in embedded `redb` databases on `main` **(unreleased)**.
- **Build engine ([Kiri Forge](https://github.com/libracoder/kiri-forge))**: bundled Dockerfile builder used by `kiri build`, with an on-demand BuildKit container for unsupported builds and `docker build`.
- **macOS VMM (`crates/kiri-vmm`)**: Hypervisor.framework (`hvf`) and Apple Virtualization.framework (`vz`) backends, a custom 10 MB Linux 6.18 guest kernel and a userspace NAT.

## Install

Requirements: macOS 12.3 or later (Apple silicon or Intel), Windows 10 or 11 with WSL 2 (x86-64 or Arm), or Linux on x86-64 or arm64 (packages tested on Ubuntu and Fedora).

```bash
# macOS (Homebrew): desktop app in /Applications
brew install --cask libracoder/kiri/kiri
# or headless CLI and daemon service:
brew install libracoder/kiri/kiri && brew services start kiri && kiri setup
```

| Platform | Package |
|----------|---------|
| macOS 12.3 or later (Apple silicon or Intel) | `.dmg` from [runkiri.com/releases](https://runkiri.com/releases/) |
| Windows 10 and 11 (x86-64 or Arm, with WSL 2) | `.msi` from [runkiri.com/releases](https://runkiri.com/releases/) |
| Linux (x86-64 or arm64) | `.deb`, `.rpm` or `.AppImage` from [runkiri.com/releases](https://runkiri.com/releases/), or Nix flake `github:libracoder/kiri` (`services.kiri.enable = true;`) |

On first launch, Kiri creates a `kiri` Docker context. Start a container:

```bash
kiri run --rm alpine echo hello
```

## Architecture

```
kiri CLI ─────────┐
kiri UI ──────────┼─ Docker Engine API ─► kiri daemon ── vsock ──► guest agent (PID 1)
docker, compose ──┘                       owns the VM              clone3 → container
                                               │
                                          Kiri Forge (kiri build)
```

**Request path.** Clients connect over `~/.kiri/run/docker.sock` (macOS), `/run/kiri/docker.sock` (packaged Linux) or `npipe:////./pipe/kiri` relayed to `kiri bridge` in WSL 2 (Windows). The daemon pulls and pushes images on the host, persists state in `redb` (`state.db`, `images.db`) on `main` **(unreleased)**, and sends container operations to `kiri-init` over vsock (macOS) or a Unix socket (Linux and WSL 2). `kiri build` runs through a `kiri-forge worker` process in the daemon; unsupported builds and `docker build` run in an on-demand BuildKit container.

**Container start.** `kiri-init` starts each container with one `clone3` call (`CLONE_INTO_CGROUP`) into new namespaces and its cgroup v2, without `runc` or a per-container shim. The child mounts overlayfs, calls `pivot_root`, keeps Docker's default capabilities and installs a seccomp filter (plus AppArmor `kiri-default` on Linux hosts with AppArmor enabled). Networking is configured directly with rtnetlink and `nf_tables`. One `poll()` loop in `kiri-init` reaps children, streams output, relays ports, answers DNS and runs DHCP.

**Platforms.** On **macOS**, containers run inside one Linux VM booting a custom 10 MB Linux 6.18 kernel with `kiri-init` (~900 KB) as PID 1; the VM stops after 60 seconds idle (daemon uses about 15 MB) and restarts in about 0.15 seconds. On **Linux**, there is no VM: `kiri-init` runs as a host process on the host kernel with host storage, and in Kubernetes node mode (`kiri node enable`, `unix:///run/kiri/cri.sock`) Kiri runs one `kiri-keeper` process per pod so pods survive daemon restarts. On **Windows**, the Linux engine runs in a WSL 2 distribution on the WSL 2 kernel behind `kiri-win.exe`.

### macOS VM backends

| | `hvf` | `vz` |
|---|---|---|
| Framework | Hypervisor.framework (Kiri's own VMM) | Apple Virtualization.framework |
| Default on `main` **(unreleased)** | Apple silicon with macOS 15 or later | Intel Macs, macOS earlier than 15, or nested virtualization enabled |
| amd64 images on Apple silicon | Not supported | Supported through Rosetta |
| Nested virtualization (`/dev/kvm`) | Not supported | Apple M3 or later, macOS 15 or later |
| VM network | Kiri userspace NAT (always) | macOS shared NAT by default, userspace NAT optional |
| Memory returned to macOS | While the VM runs (virtio balloon) and when it stops | When the VM stops |

In 0.3.4, `vz` is the default on every Mac. On `main` **(unreleased)**, switch backends with `kiri vm set --vmm auto|hvf|vz` followed by `kiri engine restart`. See [docs/development.md](docs/development.md#architecture) and [docs/features.md](docs/features.md#macos-vm-backends).

## Features

| Area | Support |
|------|---------|
| **Containers** | `run`, `exec`, `logs`, `attach`, `stop`, `kill`, `restart`, `pause`, `update`, `stats`, `top`, `diff`, `export`, `commit`, bidirectional `cp`, health checks. Records persist across daemon restarts. |
| **Limits and isolation** | `--memory`, `--cpus`, `--cpu-shares`, `--pids-limit`, `--shm-size`, Docker default capabilities, default seccomp filter, Linux AppArmor (`kiri-default`), `--cap-add`, `--cap-drop`, `--privileged`, `--read-only`, `no-new-privileges`. Blocks vsock sockets and `io_uring`. |
| **Networking** | Default bridge, user-defined networks with DNS by name and alias, `-p`/`-P` (TCP and UDP), `--network host\|none\|container:<name>`, IPAM, IPv6, `--internal`, `host.docker.internal` (disable loopback via `KIRI_HOST_LOOPBACK=off`). |
| **Local domains** | `http://<name>.kiri.local` and `<service>.<project>.kiri.local` (plus `*.kiri.localhost`), with HTTPS from a local CA. |
| **Storage** | Named and anonymous volumes, bind mounts, `--tmpfs`, `--mount`, NFSv3/v4 volumes. macOS bind mounts use an FSEvents-backed metadata cache and persist `chown`/`chgrp` across VM restarts. |
| **Images** | `pull`, `push`, `tag`, `save`, `load`, `history`, `search`, insecure registries and mirrors (`~/.kiri/daemon.json`), `kiri scan` (Grype). Built-in `docker-credential-osxkeychain` and `docker-credential-wincred` **(unreleased)**. |
| **Builds and Compose** | `kiri build` uses Forge first, BuildKit for unsupported builds; `docker build` and `buildx` use BuildKit. Compose: `up`, `down`, `ps`, `logs`, `exec`, health checks, multiple networks, events. |
| **Kubernetes** | `kiri k8s start` runs a single-node k3s cluster (ready in about 20 s, LoadBalancer on `localhost`). Linux CRI v1 node runtime ([docs/kubernetes-node.md](docs/kubernetes-node.md)). |
| **Linux machines** | `kiri machine create dev --distro ubuntu` creates a persistent environment with your user, `sudo`, host or local home and optional systemd. |
| **GPU (beta) and USB (beta)** | `--gpus` and CDI (macOS Apple silicon Metal bridge and inference proxy, Windows WSL 2 CUDA/DirectX, Linux CDI specs, Kubernetes 1.37 DRA plugin); host USB passthrough via `kiri usb`. |
| **Share and import** | `kiri share 3000` publishes a local port or container at a public URL; `kiri import` copies images, volumes and containers from OrbStack (macOS) or Docker Desktop (macOS and Windows). |
| **State, UI and updates** | `redb` metadata databases with automatic JSON migration **(unreleased)**; desktop app in 42 languages (logs, terminal, file browser); verified updates on macOS and Windows, version checks on Linux. |

See [docs/features.md](docs/features.md) for all options, limits and known issues.

## Commands

Commands such as `kiri run`, `kiri ps`, `kiri exec` and `kiri compose` run the bundled Docker CLI (or `docker` on `PATH`) against Kiri's daemon, ignoring the active Docker context ([`crates/kiri/src/docker.rs`](crates/kiri/src/docker.rs)). `kiri build` uses Forge first and falls back to BuildKit for builds Forge does not support.

```bash
kiri run -d --name web -p 8080:80 nginx     # then open http://web.kiri.local
kiri ps
kiri logs -f web
kiri exec -it web sh
kiri compose up -d
kiri build -t myapp .
kiri k8s start                              # single-node k3s, kubectl context `kiri`
kiri machine create dev --distro ubuntu && kiri machine shell dev
```

<details>
<summary>All Kiri-specific commands</summary>

| Command | Description |
|---------|-------------|
| `kiri start` | Start Kiri after it was stopped |
| `kiri engine start \| stop \| restart \| status [--json]` | Control or inspect the engine |
| `kiri vm [status \| set OPTIONS]` | Show or change macOS VM settings: `--vmm auto\|hvf\|vz` **(unreleased)**, `--shared-nat on\|off`, `--userspace-nat on\|off`, `--nested-virtualization on\|off`, `--fast-cores on\|off` **(unreleased)** |
| `kiri k8s start \| stop \| status [--json] \| delete \| set OPTIONS` | Manage the single-node Kubernetes cluster |
| `kiri node enable [--yes] \| disable [--yes]` | Enable or disable Linux Kubernetes CRI node mode |
| `kiri machine create NAME [--distro D] \| list [--json] \| shell NAME \| stop NAME \| delete NAME` | Manage Linux machines |
| `kiri share PORT\|CONTAINER [--name N]` | Publish a local port or container at a public URL |
| `kiri import [orbstack \| desktop-linux]` | Import images, volumes and containers (macOS and Windows; `orbstack` on macOS only) |
| `kiri domains [set --http N --https N \| reset] [--json]` | Show or change local domain router ports |
| `kiri registry [insecure \| mirror] [list \| add X \| remove X]` | Manage insecure registries and Docker Hub mirrors |
| `kiri proxy [status \| set OPTIONS \| system \| off \| import PATH \| example]` | Manage proxy settings |
| `kiri gpu [status \| enable \| disable \| setup \| inference \| test \| dra-plugin \| dra-manifest]` | Manage GPU passthrough (beta), Linux CDI specs and the Kubernetes DRA plugin |
| `kiri usb [list [--json]] \| attach DEVICE \| detach DEVICE` | Manage USB devices for containers (beta) |
| `kiri scan [--json] [--history] IMAGE` | Scan an image for known CVEs with Grype |
| `kiri storage [status \| reclaim]` | Show disk usage or return unused VM disk space to the host |
| `kiri build-with [docker \| kiri]` | Select the engine whose BuildKit runs `docker build` |
| `kiri builder use [forge \| buildkit]` | Select the builder for `kiri build` (default `forge`; override per build with `kiri build --builder forge\|buildkit`) |
| `kiri update [--check]` | Install the latest release (macOS), or check for one with `--check` (all platforms) |
| `kiri doctor [--json]` | Check the installation and print a fix for each failed check |
| `kiri diag logs \| report` | Show logs, or create a redacted report file |
| `kiri bench [--runs N] [--network none\|bridge]` | Measure container start time (macOS) |
| `kiri ui` | Open the desktop window |

`--json` prints machine-readable output on one line (`kiri registry` and `kiri share status` also accept it).

</details>

To use the standard `docker` CLI directly, pass `--context kiri` or switch the default context with `docker context use kiri`:

| Area | Supported commands |
|------|--------------------|
| Containers | `run` `create` `start` `stop` `kill` `restart` `rm` `exec` `logs` `attach` `wait` `rename` `pause` `unpause` `update` `stats` `top` `diff` `export` `commit` `cp` `ps` `inspect` `container prune` |
| Images | `pull` `push` `tag` `images` `rmi` `save` `load` `history` `search` `login` `image prune` |
| Builds and Compose | `build` `buildx build` `compose up` `down` `ps` `logs` `exec` |
| Networks, volumes, system | `network create\|ls\|rm\|inspect\|connect\|disconnect`, `volume create\|ls\|rm\|inspect\|prune`, `system df` `events` `info` `version` |

## Benchmarks

All figures are medians measured with the same `docker` CLI and images in one session per machine. The macOS figures predate `hvf` becoming the default backend on `main`.

### macOS (2026-10-24)

Apple silicon Mac, macOS 27.0.1; `alpine:latest` running `true` and removed, default bridge network, 30 runs after 5 warm-ups with `docker` CLI 29.7.2 ([`bench/results.json`](bench/results.json)). During the run OrbStack had 86 containers and a Kubernetes cluster running, so its numbers are pessimistic.

| Engine | Docker Engine API, p50 | p99 | `docker` CLI, p50 | p99 |
|--------|----------------------:|----:|------------------:|----:|
| **Kiri** | **2.55 ms** | **4.72 ms** | **14.2 ms** | **17.4 ms** |
| Docker Desktop | 213 ms | 774 ms | 243 ms | 351 ms |
| OrbStack | 380 ms | 829 ms | 442 ms | 2383 ms |

Most of Kiri's 14.2 ms via `docker` CLI is CLI startup time. Engine overhead on macOS: VM cold boot to ready 112 ms (guest kernel to PID 1: 8 ms), clean shutdown 2.2 ms, restart after idle stop ~150 ms, daemon memory while VM is stopped ~15 MB, daemon idle CPU 0.0 %, per-container shim memory 0 MB, host-to-guest vsock round trip 31 µs p50 / 62 µs p99, guest kernel 10 MB, guest agent under 1 MB.

### Linux (2026-10-26)

16-core x86-64 PC, Ubuntu 24.04.4 in WSL 2 (kernel 6.6.87, 32 GB); six engines via `bench/suite.sh` and `docker` CLI 29.8.2 (`nerdctl` via its own CLI), hyperfine medians of 30 runs (latencies) and 5 runs (transfers) after 3 warm-ups ([`bench/ubuntu-2026-10-26.md`](bench/ubuntu-2026-10-26.md)).

| Engine | `run --rm alpine true` | `exec … true` | 200 MB container → host | 1 GB bind-mount write | 1 GB bind-mount read | `build`, 3 layers, no cache | Published port |
|--------|----:|----:|----:|----:|----:|----:|----:|
| **Kiri** | **188 ms** | 187 ms | **209 MB/s** | **1467 MB/s** | **3851 MB/s** | **1113 ms** | 10.3 Gbit/s |
| Docker Engine | 697 ms | 224 ms | 56 MB/s | 819 MB/s | 1307 MB/s | 1723 ms | **100.7 Gbit/s** |
| Podman | 1105 ms | 274 ms | 70 MB/s | 593 MB/s | 907 MB/s | 1148 ms | 51.9 Gbit/s |
| nerdctl | 631 ms | **57 ms** | 72 MB/s | 845 MB/s | 1485 MB/s | 1211 ms | 52.4 Gbit/s |
| Colima | 635 ms | 226 ms | 20 MB/s | 493 MB/s | 1496 MB/s | 2472 ms | 0.8 Gbit/s |
| Docker Desktop | 714 ms | 224 ms | 114 MB/s | 826 MB/s | 1283 MB/s | 2008 ms | 87.8 Gbit/s |

In this run Kiri trailed `nerdctl` on `exec` (187 ms vs 57 ms, dominated by the 185-190 ms Linux `docker` CLI startup; over the Docker API via `bench/api.sh`, Kiri `exec` was 17 ms vs Docker Engine's 50 ms and lifecycle was 33-47 ms vs 531 ms) and trailed on published ports (10.3 Gbit/s under user-space relay vs Docker Engine's 100.7 Gbit/s). Same-day re-measurements after adding Linux kernel nftables DNAT and stdin flow control reached 55.8-58.0 Gbit/s on published ports and 200-207 MB/s on 200 MB host → container streams (Docker Engine: 129-163 MB/s).

### Windows (2026-10-25)

Windows 11 Pro on a 16-core x86-64 PC, WSL 2.6.3; `bench/compare.ps1` from Windows with `docker` CLI 29.9.2, medians of 20 runs ([`bench/windows-2026-10-25.md`](bench/windows-2026-10-25.md)).

| | Kiri | Docker Desktop |
|---|----:|----:|
| `docker run --rm alpine true` | **78 ms** | 491 ms |
| `docker exec … true` | **57 ms** | 89 ms |
| 200 MB container → host | **255 MB/s** | 40 MB/s |

200 MB host → container was not comparable in that run (Docker Desktop: 31 MB/s) due to Kiri's 4 MiB pending stdin cap at the time. Reproduce locally with `kiri bench --network bridge --runs 30` (macOS) or `bench/suite.sh` (Linux).

## Limitations

- **amd64 on Apple silicon (`hvf`)**: `hvf` does not support Rosetta, so amd64 containers fail with `exec format error`. Switch to `vz` (`kiri vm set --vmm vz && kiri engine restart`) with Rosetta installed. Intel Macs refuse images without an amd64 variant.
- **Nested virtualization on macOS**: requires Apple M3 or later, macOS 15 or later, and `vz` (refused under `hvf`).
- **Published port throughput on Linux**: 10.3 Gbit/s under user-space relay and 55.8-58.0 Gbit/s with kernel nftables DNAT, compared with Docker Engine's 100.7 Gbit/s on loopback ([`bench/ubuntu-2026-10-26.md`](bench/ubuntu-2026-10-26.md)).
- **Builds**: `--platform` accepts one platform per build; multi-platform manifest lists cannot be loaded directly via the `docker` exporter. Forge does not build from Git URLs or `ADD <git>` (falls back to BuildKit).
- **Storage and mounts**: VM disks grow online at boot and never shrink (`kiri storage reclaim` returns unused space). SMB (`cifs`) volumes are not supported on macOS.
- **GPU (beta) and USB (beta)**: Intel Macs are not supported for GPU passthrough. On Apple silicon, containers get `/run/kiri/gpu.sock` (Metal compute bridge and OpenAI-compatible inference proxy), not a raw GPU device or CUDA; Linux does not execute CDI hooks. On macOS, USB devices disconnect during sleep and reattach on wake.
- **macOS shared NAT ICMP**: on some macOS 15+ setups, `vz` shared NAT drops ICMP echo packets; switch to `--userspace-nat on`.

## Comparison

| | Kiri | Docker Desktop | OrbStack | Colima |
|---|:---:|:---:|:---:|:---:|
| Open source | ✅ Apache-2.0 | ❌ | ❌ | ✅ MIT |
| Free for work use | ✅ | Paid for larger companies | Paid | ✅ |
| macOS | ✅ | ✅ | ✅ | ✅ |
| Windows | ✅ | ✅ | ❌ | ❌ |
| Linux | ✅ | ✅ | ❌ | ✅ |
| Works with the `docker` CLI, Compose and buildx | ✅ | ✅ | ✅ | ✅ |
| Desktop application | ✅ | ✅ | ✅ | ❌ |
| Kubernetes | ✅ | ✅ | ✅ | ✅ |
| Linux machines | ✅ | ❌ | ✅ | ❌ |
| Local domains with HTTPS | ✅ | ❌ | ✅ | ❌ |
| VM stops when idle | ✅ | ✅ | ❌ | ❌ |
| Import from other engines | ✅ | ❌ | ✅ | ❌ |
| Container start on macOS (Docker API, p50) | **2.55 ms** | 213 ms | 380 ms | not measured |

## Documentation

- [docs.runkiri.com](https://docs.runkiri.com): user guides
- [docs/features.md](docs/features.md): supported features, settings, release files and known issues
- [docs/development.md](docs/development.md): building from source, architecture and repository layout
- [docs/kubernetes-node.md](docs/kubernetes-node.md): Kiri as a CRI v1 runtime on Linux nodes
- [docs/releases](docs/releases): release notes

## Roadmap

The latest release is [0.3.4](docs/releases/0.3.4.md). Work merged on `main` since then includes the `hvf` default on macOS, `redb` state storage, `docker-credential-wincred` and security hardening. The next milestone is [0.4.0](https://github.com/libracoder/kiri/milestone/8) (Coolify support). See [ROADMAP.md](ROADMAP.md).

## Community

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and [`good first issue`](https://github.com/libracoder/kiri/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

<p>
  <a href="https://discord.gg/K5A8wuqcC">
    <img src="https://img.shields.io/badge/Join%20our%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Join our Discord" />
  </a>
</p>

<p align="center">
  <a href="https://www.star-history.com/#libracoder/kiri&Date">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=libracoder/kiri&type=Date&theme=dark">
      <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=libracoder/kiri&type=Date">
    </picture>
  </a>
</p>

Contributors:

<a href="https://github.com/libracoder/kiri/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=libracoder/kiri&max=200" alt="Contributors" />
</a>

## Security

To report a security issue privately, see [SECURITY.md](SECURITY.md). For release signing and verification, see [RELEASES.md](RELEASES.md).

## License

[Apache-2.0](LICENSE). Third-party licenses are in [NOTICE](NOTICE). The guest kernel is Linux (GPL-2.0); its config, patches and source offer are in [`guest/kernel`](guest/kernel).

The name "Kiri" and the Kiri logo are not covered by the license. Forks must use a different name and logo.
