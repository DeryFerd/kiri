# Features

Reference for the features, settings and known issues of Kiri on `main`.

The latest release is 0.3.4. Items marked **(unreleased)** are merged on `main`
but are not part of 0.3.4.

## Contents

- [Platforms](#platforms)
- [Containers](#containers)
- [Resource limits and isolation](#resource-limits-and-isolation)
- [macOS VM backends](#macos-vm-backends)
- [Networking](#networking)
- [Local domains](#local-domains)
- [Storage](#storage)
- [macOS bind mounts](#macos-bind-mounts)
- [Images and registries](#images-and-registries)
- [Proxy](#proxy)
- [Builds](#builds)
- [Vulnerability scanning](#vulnerability-scanning)
- [Compose](#compose)
- [Kubernetes](#kubernetes)
- [Linux machines](#linux-machines)
- [GPU passthrough (beta)](#gpu-passthrough-beta)
- [USB devices (beta)](#usb-devices-beta)
- [Persistent state](#persistent-state)
- [Desktop application](#desktop-application)
- [Host integration](#host-integration)
- [Releases and updates](#releases-and-updates)
- [Company certificates](#company-certificates)
- [Known issues](#known-issues)

## Platforms

| Host | Requirements | Container kernel |
|------|--------------|------------------|
| macOS, Apple silicon | macOS 12.3 or later | Kiri's arm64 guest kernel in a VM |
| macOS, Intel | macOS 12.3 or later | Kiri's x86-64 guest kernel in a VM |
| Windows 10 and 11, x86-64 or Arm | WSL 2 | The WSL 2 kernel |
| Linux, x86-64 or arm64 | `.deb`, `.rpm`, Nix flake, or AppImage (x86-64). Packages are tested on Ubuntu and Fedora | The host kernel (no VM) |

## Containers

- **Lifecycle**: `run` (`--rm`, `-d`, `-it`, `-e`, `-u`, `-w`, `--name`,
  `--restart`, `--entrypoint`), `exec`, `logs`, `attach`, `stop`, `kill`,
  `restart`, `rm`, `wait`, `rename`, `pause`, `unpause`, `update`, `stats`,
  `top`, `diff`, `export`, `commit`, `container prune`.
- **Copy**: `cp` in both directions, for running and stopped containers.
- **Health checks**: `--health-cmd` and the other `--health-*` options,
  including `--health-start-interval`, and `ps --filter health=`.
- **Filters**: supported on every list endpoint.
- **API**: Docker Engine API 1.48 (minimum 1.24).
- Container records persist across daemon restarts. See
  [Persistent state](#persistent-state).
- **Standalone raw mode (`kiri raw run`)**: runs a single container in its own
  guest without the daemon (`kiri raw run [--rm] [-e KEY=VALUE]...
  [-p [HOST_IP:]HOST_PORT:GUEST_PORT]... [--network bridge|host|none] IMAGE
  [COMMAND...]`), defaulting to bridged networking with outbound internet, DNS,
  and repeatable `-p` TCP port forwarding (binding `127.0.0.1` by default).

## Resource limits and isolation

- **Limits**: `--memory`, `--cpus`, `--cpu-shares`, `--pids-limit`, `--shm-size`.
- **Capabilities**: Docker's default set, `--cap-add`, `--cap-drop`, `--privileged`.
- **Seccomp**: a default filter, or `--security-opt seccomp=unconfined`.
- **AppArmor**: on Linux hosts with AppArmor enabled, containers run under the
  `kiri-default` profile. Override it with
  `--security-opt apparmor=unconfined|<profile>`.
- **Other options**: `--read-only`, `--security-opt no-new-privileges`.
- **Always enforced**: privileged and unconfined containers still cannot open
  vsock sockets (the host transport on macOS), and `io_uring` stays blocked by
  default. Workloads that need `io_uring` (such as Apache Iggy or TigerBeetle)
  can opt in per container with `--security-opt io_uring=allow` (or
  `io_uring:allow`) or label `kiri.io_uring=true`. On macOS, the guest kernel
  also blocks `IORING_OP_SOCKET(AF_VSOCK)` with `EAFNOSUPPORT` (verified at
  runtime by `kiri-init`, failing closed on older kernels). On Linux hosts,
  `io_uring` opt-in requires either kernel-level `AF_VSOCK` denial or Kiri's
  default AppArmor profile with enforced `deny network vsock,` (`abi/3.0`),
  failing closed otherwise (for example, under `--privileged` or
  `apparmor=unconfined` on a host kernel with `AF_VSOCK` enabled). Note that
  operations submitted through `io_uring` bypass syscall-level rules in custom
  seccomp profiles.

### Control sockets

`docker.sock` and `cri.sock` (CRI and the containerd API) are created with these
permissions:

| Host | Path | Access |
|------|------|--------|
| macOS | `~/.kiri/run/` | The user running the daemon. `cri.sock` is mode `0600` |
| Linux, packaged | `/run/kiri/` | Root and members of the `kiri` group |
| Linux, Kubernetes node mode | `/run/kiri/cri.sock` | Root only |

Membership of the `kiri` group is root-equivalent, as with the `docker` group.

On `main` **(unreleased)**, `cri.sock` applies the same live group check as
`docker.sock`. The daemon checks group membership on each new connection and
closes open connections of accounts removed from the group.

### Hardening on `main` (unreleased)

- **Linux cgroups**: agent recovery inside a delegated cgroup keeps the parent
  cgroup's resource limits, and parent cgroup recreation preserves strict
  controller enforcement. Fallback to `/sys/fs/cgroup/kiri` is refused by
  default for delegated cgroups and for ancestors with finite hard limits; set
  `KIRI_STRICT_CGROUP=1` to enforce this everywhere, or `KIRI_STRICT_CGROUP=0`
  to allow root fallback.
- **Build context isolation**: on Linux, `POST /kiri/build` verifies that both
  the client and the persistent `kiri-forge` worker match the daemon's mount
  namespace and root, hot-swapping mismatched workers and falling back cleanly
  when a client sees a different folder.
- **Inter-container traffic**: `enable_icc=false` also drops traffic routed
  between containers through the bridge gateway.
- **Internal networks**: on Linux hosts and WSL 2, containers on `--internal`
  networks cannot reach ports that Kiri publishes on the host.
- **Guest relay**: guest-initiated vsock connections are limited in total and per
  port. Connections to the containerd vsock port must complete their handshake
  within a deadline.
- **Plugin secrets**: secrets are stored in the macOS Keychain when it is
  available, or in a mode `0600` file. A plugin update that adds elevated access,
  or that is unsigned, does not receive the previously stored secrets.
- **Build URL fetches**: Forge checks `ADD <url>`, URL contexts and every
  redirect against a destination policy. See [Host access](#host-access).
- **Local domains**: the router rejects cross-site write requests and
  cross-site WebSocket upgrades.

## macOS VM backends

On macOS, containers run in one Linux VM. Kiri has two VM backends:

| Backend | Framework | Requirements |
|---------|-----------|--------------|
| `hvf` | Hypervisor.framework, with Kiri's own virtual machine monitor | Apple silicon and macOS 15 or later (hardware GICv3) |
| `vz` | Apple Virtualization.framework | Any supported Mac |

In 0.3.4, `vz` is the default and `hvf` is opt-in through `KIRI_VMM=hvf`.

On `main` **(unreleased)**, the default setting is `auto`. It selects `hvf` when
the Mac supports it. It selects `vz` on Intel Macs, on macOS versions earlier than
15, and when nested virtualization is enabled. A saved `hvf` setting falls back to
`vz` on an unsupported Mac.

| Capability | `hvf` | `vz` |
|------------|-------|------|
| amd64 containers on Apple silicon | Not supported | Supported through Rosetta |
| Nested virtualization (`/dev/kvm`) | Not supported | Apple M3 or later, macOS 15 or later |
| VM network | Userspace NAT (always) | macOS shared NAT by default, userspace NAT optional |
| Memory returned to macOS | While the VM runs, and when it stops | When the VM stops |
| Fast cores setting | Supported | No effect |

**To run amd64 containers on Apple silicon, use the `vz` backend with Rosetta
installed.** Under `hvf`, an amd64 container fails with `exec format error`:

```sh
softwareupdate --install-rosetta
kiri vm set --vmm vz
kiri engine restart
```

### `hvf` implementation

- The block device runs on a dedicated I/O thread, and shared folders run on a
  pool of four worker threads. Host file I/O does not block vCPU threads.
- Freed guest memory is returned to macOS while the VM runs, through the virtio
  balloon and free page reporting.
- The userspace NAT handles DHCP, TCP, UDP, DNS and ICMP echo with standard macOS
  sockets. It does not use macOS Internet Sharing or bind port 53 on the Mac.
- vCPU, block, shared folder, network and vsock threads run at
  `QOS_CLASS_USER_INITIATED`, so macOS prefers the performance cores for them
  when the Mac is under load. Disable this with `--fast-cores off`.

### VM settings

```text
kiri vm [status]
kiri vm set [--vmm auto|hvf|vz] [--shared-nat on|off] [--userspace-nat on|off]
            [--nested-virtualization on|off] [--fast-cores on|off]
```

`kiri vm status` prints the configured and running values. `kiri vm set` writes
`~/.kiri/vm.json`, and changes apply at the next VM start (`kiri engine restart`).
Environment variables in the daemon's environment override the file.

| Option | `vm.json` key | Environment variable | Default |
|--------|---------------|----------------------|---------|
| `--vmm` (unreleased) | `vmm` | `KIRI_VMM` | `auto` |
| `--shared-nat` | `shared_nat` | `KIRI_SHARED_NAT` | `on` (`vz` only) |
| `--userspace-nat` | `userspace_nat` | `KIRI_USERSPACE_NAT` | `off` (always on with `hvf`) |
| `--nested-virtualization` | `nested_virtualization` | `KIRI_NESTED_VIRTUALIZATION` | `off` |
| `--fast-cores` (unreleased) | `fast_cores` | `KIRI_FAST_CORES` | `on` (`hvf` only) |

Settings › Resources sets the VM's CPUs, memory, swap and disk size in the same
file. `KIRI_CPUS`, `KIRI_MEMORY_MIB`, `KIRI_SWAP_MIB` and `KIRI_DISK_GB` override
them. The disk grows online at boot and never shrinks.

### Nested virtualization

`kiri vm set --nested-virtualization on` exposes `/dev/kvm` to Linux workloads in
the VM. It requires an Apple M3 or later, macOS 15 or later, and the `vz` backend.
With `--vmm auto`, enabling it selects `vz`. With `--vmm hvf`, it is refused.

On Linux, containers use the host's `/dev/kvm`. On Windows, set
`nestedVirtualization=true` in `.wslconfig` and restart WSL.

### Idle behavior

- The VM stops after 60 seconds with no running containers, `exec` sessions or API
  requests (`KIRI_IDLE_SECS`, `0` disables it). The daemon then uses about 15 MB of
  memory.
- The VM restarts on the next request, in about 0.15 seconds.
- `kiri engine start | stop | restart | status [--json]` controls the engine.
  `status` does not wake a stopped VM.

## Networking

- **Networks**: a default bridge, user-defined networks with DNS by container name
  and alias, `--network host|none|container:<name>`, `network connect` and
  `network disconnect`.
- **Published ports**: `-p` and `-P` for TCP and UDP, on all interfaces by default.
  `-p 127.0.0.1:8080:80` restricts a port to loopback.
- **IPAM**: `--subnet`, `--gateway`, `--ip-range`, `--aux-address`, `--ip`,
  `--mac-address`. `kiri addresses set CIDR` sets the pool for new networks.
- **DNS and hosts**: `--dns`, `--dns-search`, `--dns-option`, `--domainname`,
  `--add-host`, `--link`.
- **IPv6**: `--ipv6` (Compose `enable_ipv6`) adds an IPv6 subnet from `--subnet`,
  or a generated `/64` in `fd00::/8`. The default bridge is IPv4-only, as in Docker.
- **Isolation**: `--internal` networks are isolated by nftables rules and the
  embedded DNS server. These bridge options are supported:
  - `com.docker.network.bridge.enable_icc=false`
  - `com.docker.network.bridge.host_binding_ipv4=<ip>`
  - `com.docker.network.bridge.gateway_mode_ipv4=isolated` or
    `inhibit_ipv4=true`, which give the host no address on an internal network

Behavior to note:

- **Disconnecting networks**: a container can be disconnected from any of its
  networks. Another attached network then provides the default route. With no
  networks left, the container behaves as with `--network none`. Stop a running
  container before disconnecting its first network.
- **Shared namespaces**: with `--network container:<name>` (Compose
  `network_mode: service:x`), restart the dependent containers after the target
  container restarts. Until then they keep the old, empty network namespace. This
  matches Docker.

### Host access

`host.docker.internal` resolves to the host. On macOS it reaches services on the
Mac's `127.0.0.1` and `::1`, over TCP and UDP.

For untrusted workloads such as CI jobs, set `KIRI_HOST_LOOPBACK=off` in the
daemon's environment. Containers then cannot reach host loopback services through
`host.docker.internal`, or through the VM gateway with userspace NAT. Kiri's build
mirror remains reachable. The daemon reads the variable once, at startup.

On `main` **(unreleased)**, the setting also applies to Forge's `ADD <url>`
instructions, URL build contexts and redirects, including requests sent through a
proxy. Forge always refuses link-local, cloud metadata and VM gateway addresses,
and the ports of the local domain router, whatever the setting.

## Local domains

| Name | Setup |
|------|-------|
| `http://<name>.kiri.localhost` | None |
| `http://<name>.kiri.local` | Enable in the first-launch prompt or Settings › Domains |
| `<service>.<project>.kiri.local` | Compose services, once `kiri.local` is enabled |

- The label `dev.kiri.domain=api.myapp` sets a container's names explicitly.
- Selecting `kiri.local` changes the preferred suffix Kiri displays (and
  manages `/etc/resolver/kiri.local` on macOS); `*.kiri.localhost` continues to
  route to the same containers. On macOS, browsers that block `.local` lookups
  (such as Microsoft Edge) need Local Network permission under System Settings ›
  Privacy & Security › Local Network.
- HTTPS certificates are issued by a local certificate authority in `~/.kiri/tls`.
  Its name constraints allow only `*.kiri.local` and `*.kiri.localhost`. Settings ›
  Domains › HTTPS adds it to the macOS trust settings.
- `kiri domains` prints the router ports. `kiri domains set --http 8080 --https 8443`
  changes them without a restart, and `kiri domains reset` restores the defaults
  (80 and 443).

## Storage

- **Volumes**: named and anonymous volumes, and the `volume` commands.
- **Mounts**: bind mounts, `--tmpfs` and `--mount`.
- **Bind volumes**: local volumes with
  `driver_opts: {type: none, o: bind, device: /path}`.
- **NFS volumes**: local volumes with `type=nfs`. Kiri supports NFSv3, NFSv4.0 and
  NFSv4.1 with `addr=`, `nfsvers=`, `hard`, `soft`, `timeo`, `retrans`, `ro`, `rw`
  and `noatime`.
- **Encryption**: the macOS guest kernel includes `dm-crypt` for LUKS volumes.
- **Disk usage**: `kiri storage status` prints the data location and usage.
  `kiri storage reclaim` returns unused VM disk space to the host.

## macOS bind mounts

Host folders are shared with the VM over virtiofs.

- **Metadata cache**: while FSEvents monitors every active bind source, the guest
  holds a 15-second cache lease on file metadata, renewed every 5 seconds. A
  change on the Mac invalidates the affected entries. Network volumes (SMB, NFS,
  WebDAV) keep the default 1-second timeout, because FSEvents does not report
  changes made by other hosts. `KIRI_NO_BIND_CACHE=1` disables the lease.
- **File events**: changes on the Mac raise inotify events in containers, so
  file watchers and hot reload work.
- **Ownership**: `chown` and `chgrp` in a container are stored in the
  `trusted.kiri.owner` extended attribute of the file on the Mac, and persist
  across VM restarts. The file's owner on the Mac does not change.
- **POSIX ACLs**: writes to `system.posix_acl_*` attributes return `EOPNOTSUPP`, so
  `cp -p`, `cp -a` and `sed -i` fall back to file modes.

## Images and registries

- **Commands**: `pull`, `push`, `tag`, `save`, `load`, `history`, `search`,
  `image prune`, `system df`. `save` and `history` accept `--platform`.
- **Credentials**: `docker login` credentials are used for pulls and pushes. Kiri
  includes `docker-credential-osxkeychain` for the macOS Keychain and, on `main`
  **(unreleased)**, `docker-credential-wincred` for Windows Credential Manager.
- **Foreign architectures**:
  - Apple silicon: amd64 images run through Rosetta with the `vz` backend only. See
    [macOS VM backends](#macos-vm-backends).
  - Intel Macs: amd64 images run natively. Images without an amd64 variant are
    refused.
  - Linux and WSL 2: foreign images require a registered `binfmt_misc` emulator.

### Insecure registries and mirrors

`~/.kiri/daemon.json` accepts Docker's `insecure-registries` and
`registry-mirrors`. Both apply to `pull`, `push`, `login` and `build`, and changes
take effect without a restart. Edit the file directly, or use Settings ›
Registries or `kiri registry insecure|mirror add|remove`. Kiri does not read or
modify Docker Desktop's `daemon.json`.

- **`insecure-registries`** takes hosts (`registry.lan:5000`) or networks
  (`10.0.0.0/8`). Kiri tries HTTPS without certificate verification, then HTTP.
- **`registry-mirrors`** takes Docker Hub pull-through mirrors, tried in order. Each
  mirror is contacted only over the scheme it is listed with.
- **Docker Hub** is always contacted over verified HTTPS, whatever the file lists.
- **Loopback registries** (`localhost` or a loopback address) are tried over
  unverified HTTPS, then HTTP, as in Docker. Names under `.localhost` are excluded.
- **Self-signed registries** must be listed, as in Docker.

Kiri is stricter than Docker in these cases:

- A network entry matches registries addressed by IP (`10.1.2.3:5000`), not host
  names that resolve into the network. The network must be a private range, or `/16`
  or longer for IPv4 and `/48` or longer for IPv6.
- An `http://` mirror is used only when its host is also listed as insecure.
- Pulls authenticated to Docker Hub use mirrors only for official (`library/`)
  images.
- If a mirror fails during a pull, or serves an image for another platform, Kiri
  tries the next mirror and then Docker Hub. The image records which mirror
  served it.
- An HTTP token service is contacted only on the registry's own host and port.
- Redirects from HTTPS to HTTP are followed only to listed hosts.

Limits: Kiri ignores a `daemon.json` that is larger than 256 KiB or is not a
regular file. It reads at most 256 hosts and 16 mirrors.

BuildKit's configuration names hosts, not networks. A registry covered only by a
network entry is available to `docker build` after an image has been pulled from it
once. Until then the `FROM` fails. To avoid this, list the registry by name.

Containers cannot change these settings through the engine API, even with access to
its socket. A container with a writable mount of the settings folder can edit the
file. A container that can create privileged containers has root-equivalent access,
as in Docker.

## Proxy

Settings › Network and `kiri proxy` (`status`, `set`, `system`, `off`,
`import PATH`, `example`) manage `proxy.json`:

| Daemon | Path |
|--------|------|
| macOS, or a daemon run by a user | `~/.kiri/proxy.json` |
| Linux `kiri.service` and Windows (WSL 2) | `/var/lib/kiri-daemon/.kiri/proxy.json` |

Changes apply without a restart. At startup the daemon logs the file path, the
active settings without credentials, and any validation errors.

## Builds

| Command | Builder |
|---------|---------|
| `kiri build` | Forge by default. Unsupported builds use BuildKit |
| `docker build`, `docker buildx build` | BuildKit in a Kiri container |

The BuildKit container starts on demand and stops when idle. `--platform` accepts
one platform per build. On Apple silicon, amd64 build steps in Kiri's BuildKit
container use Rosetta with `vz`, and BuildKit's bundled QEMU with `hvf`.

`kiri build-with docker|kiri` selects whether plain `docker build` uses the BuildKit
of the current Docker context's engine or Kiri's. It does not enable Forge.

### Forge

Forge is Kiri's build engine, developed in
[kiri-forge](https://github.com/libracoder/kiri-forge). It ships with Kiri as the
`kiri-forge` executable. It reads the build context in place and writes the image
to Kiri's store without BuildKit. If Forge does not support a build, `kiri build`
prints the reason and uses BuildKit.

Select the builder with one of these, in order of precedence:

1. `kiri build --builder forge|buildkit` for one build.
2. `KIRI_NATIVE_BUILD=1` (Forge) or `KIRI_NATIVE_BUILD=0` (BuildKit).
3. `kiri builder use forge|buildkit`, or Settings › Builds.

`kiri builder` prints the active builder and the Forge version.
`kiri builder check` and `kiri builder update` manage Forge updates separately from
Kiri. The former builder name `kiri` is accepted as an alias of `forge`.

Forge parses and plans each Dockerfile in a separate process with no network or
file access. Exceeding a limit returns an error that names it:

| Limit | Value |
|-------|-------|
| Planner memory and time | 1 GiB, 5 minutes |
| Stages per build | 10,000 |
| Instructions per build | 100,000 |
| Image lookups per build | 512 |
| Rounds of `ONBUILD` triggers | 16 |
| Expanded text per build | 256 MiB |
| Stages built concurrently | 8 |
| Concurrent builds | The engine's CPU count, from 2 to 8 (`KIRI_NATIVE_BUILDS`). Others are queued |

## Vulnerability scanning

`kiri scan <image>`, or an image's Security tab, reports known CVEs using Grype on
macOS, Windows and Linux. Build pages show the same results.

- Images are scanned locally and are not uploaded.
- The first scan downloads Grype and its database (about 230 MB, 3 GB unpacked).
- Kiri keeps the last 20 scans of each image. `--history` lists them, and `--json`
  prints machine-readable output.

## Compose

- **Commands**: `up` (including `--build` and `--wait`), `down`, `ps`, `logs`,
  `exec` and events.
- **File features**: `build:`, `platform:`, health checks, multiple networks, and
  `depends_on` conditions (`service_healthy`, `service_completed_successfully`).
- **Variables**: a project's Variables tab, disabled by default, defines
  `KEY=VALUE` pairs passed to every `docker compose` command for that project. They
  override `.env` and `--env-file`. Kiri stores them as plain text in its state
  folder, and deletes them when the project is removed or forgotten.

## Kubernetes

- `kiri k8s start` runs a single-node k3s cluster in one container, ready in about
  20 seconds, and adds the `kiri` kubectl context.
- LoadBalancer services are published on `localhost`.
- `kiri k8s set` configures LAN access, TLS names, the API port, the k3s version and
  extra k3s arguments.
- On Linux, Kiri can also run as a node's CRI runtime. See
  [Kiri as a Linux Kubernetes Node Runtime](kubernetes-node.md).

## Linux machines

`kiri machine create dev --distro ubuntu` creates a persistent Linux environment,
and `kiri machine shell dev` opens a shell in it.

- Each machine has your user name, `sudo`, and on macOS `/Users` at the same path.
- `--home local` puts your home directory on the machine's own disk instead of
  sharing the host home (`/home/<you>` on macOS, `/var/home/<you>` on Linux).
  File names that differ only in case stay distinct, git and builds stay off the
  shared folder, and your host dotfiles are not loaded. `/Users` (`/home` on
  Linux) remains mounted, the home persists across stop and start, and
  `--home host` is the default. On Windows the machine user is `root` (`/root`
  is already on the machine's disk).
- `--systemd` runs systemd as the machine's init process.
- `--image` uses a custom image. If the image has a user with your UID and a home
  directory outside `/Users`, that user keeps its name and home directory.
- `docker container prune` and `docker system prune` skip stopped machines. Use
  `kiri machine delete NAME` to remove one.

## GPU passthrough (beta)

Containers request GPUs with `--gpus` or a Container Device Interface (CDI) name
(`--device vendor/class=name`). GPU support is enabled by default. Use
`kiri gpu enable | disable`, or Settings › GPU, to change it.

| Host | Mechanism |
|------|-----------|
| macOS, Apple silicon | A Unix socket at `/run/kiri/gpu.sock` in the container, relayed to a GPU bridge on the Mac |
| Windows (WSL 2) | `/dev/dxg` and the WSL driver libraries, for CUDA and DirectX, or a CDI spec without hooks when the distribution provides one |
| Linux | CDI specs in `/etc/cdi` and `/var/run/cdi`. Kiri does not run CDI hooks |

Intel Macs are not supported.

**macOS.** The container gets an API socket, not a GPU device or CUDA. The bridge
provides:

- `GET /v1/info`: GPU information.
- `POST /v1/metal/compute`: runs Metal compute shaders on the Mac.
- `/v1/models`, `/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`: a proxy
  to an OpenAI-compatible inference server on the Mac, such as Ollama, llama.cpp or
  LM Studio. Only loopback `http://` addresses are accepted.

**Linux.** `sudo kiri gpu setup` writes a CDI spec without hooks to
`/etc/cdi/kiri-*.yaml` for NVIDIA, AMD and Intel GPUs. `--dry-run` prints it
without writing.

**Kubernetes.** `kiri gpu dra-plugin` runs a kubelet plugin for Kubernetes 1.37
Dynamic Resource Allocation (DRA). `kiri gpu dra-manifest` prints the matching
`DeviceClass` and `ResourceSlice` manifests.

```text
kiri gpu [status] [--json]
kiri gpu enable | disable
kiri gpu setup [--output PATH] [--dry-run] [--force]
kiri gpu inference --url URL | --detect | --off
kiri gpu dra-plugin [OPTIONS]
kiri gpu dra-manifest [--node NAME] [--driver DRIVER]
kiri gpu test [--json]
```

## USB devices (beta)

The USB tab and `kiri usb attach DEVICE` attach a host USB device, such as a serial
adapter, Zigbee adapter or development board, to the Linux environment that runs
containers. The tab shows the device path and the matching `--device` option.

On macOS, Kiri reattaches a device that disconnects while attached, for example
after a board reset or system sleep.

## Persistent state

On `main` **(unreleased)**, Kiri stores its metadata in two embedded
[redb](https://github.com/cberner/redb) databases, both created with mode `0600`:

| Database | Location | Contents | Replaces |
|----------|----------|----------|----------|
| `state.db` | Data folder (`~/Library/Application Support/Kiri` on macOS, `/var/lib/kiri-daemon/.local/share/kiri` for the packaged Linux daemon, `~/.local/share/kiri` for non-packaged Linux/WSL runs, or `KIRI_DATA_DIR`; `/var/lib/kiri` holds the agent's layers, containers and volumes) | Containers, user networks, volumes and volume sizes | `containers.json`, `networks.json`, `volumes.json`, `volume-sizes.json` |
| `images.db` | Data folder (beside `state.db`) | Image index and guest store ID | `images.json`, `guest-store-id` |

- **Migration**: the first start imports the existing JSON files automatically.
  Kiri does not modify or delete them, so 0.3.4 can still read them after a
  downgrade. Records added by 0.3.4 are merged at the next upgrade.
- **Crash recovery**: updates are transactional. After an unclean shutdown the
  databases are repaired when they are opened.
- **Corruption**: Kiri copies a damaged database to `state.db.corrupt-*` or
  `images.db.corrupt-*`, then creates a replacement. While a copy exists,
  `docker info` shows a warning, and prunes and unforced removals of volumes and
  images are refused. Remove the copy after recovering its data to clear this state.

Settings remain in JSON files, such as `vm.json`, `gpu.json`, `proxy.json` and
`daemon.json`.

## Desktop application

- **Views**: containers, images, volumes, networks and builds, with Compose projects
  grouped. Start, stop, restart or remove a project as a unit.
- **Container pages**: details, live logs with search and level filters, a terminal,
  and a file browser with preview and download. On macOS the file browser can also
  open Finder.
- **Settings**: appearance, startup at sign-in, engine shutdown on quit, VM
  resources, networking, domains, registries, builds, storage and GPU.
- **Menu bar and tray**: shows the engine state and running containers, with start
  and stop controls. Kiri keeps running here after its window closes. A setting
  controls whether the hidden window's page stays in memory.
- **Languages**: 42 on every platform.

## Host integration

### macOS

- **Finder**: container files are mounted read-only at `~/Kiri` over NFS.
- **SSH agent**: forwarded at `/run/host-services/ssh-auth.sock`.
- **Setup**: the first launch runs `kiri setup`, which creates the Docker context,
  the LaunchAgent and the build builder. It links Compose and buildx into
  `~/.docker/cli-plugins` only when no plugin with that name exists.
  `kiri setup --uninstall` removes Kiri's plugin links.

### Linux

- Containers run on the host kernel, and the agent runs as a host process.
- The `kiri` package includes the Docker CLI, Compose and buildx. `kiri-lite`
  contains the engine only.
- To run the engine from a source build, use `cargo xtask linux` and
  `contrib/linux/kiri.service`.

### Windows

- The Linux engine runs in a WSL 2 distribution. `kiri-win.exe` serves the Docker API
  on `npipe:////./pipe/kiri` (the `kiri` Docker context) and relays it over one
  `wsl.exe` process running `kiri bridge`. No WSL or Windows network settings are
  changed.
- Kiri uses a named pipe instead of TCP because WSL's localhost relay drops
  half-closed connections, which truncates `docker run` output.
- Settings › Resources › WSL integration, disabled by default, exposes the engine to
  other WSL 2 distributions at `/mnt/wsl/kiri/sockets/<distro>/docker.sock`. When no
  `dockerd` runs in a distribution, Kiri also links `/var/run/docker.sock` and
  creates a `kiri` Docker context there. Bind mounts from that distribution's file
  system are translated through `/mnt/wsl/kiri/roots/<distro>`. Windows paths such as
  `\\wsl.localhost\<distro>\...` are also accepted.
- The MSI is a per-user installer. `kiri.ps1` in the Windows bundle installs the same
  files without it.

## Releases and updates

Release files and update feeds are published at `https://download.runkiri.com`.
File names include the architecture:

| Platform | Files | Feed |
|----------|-------|------|
| macOS, Apple silicon | `Kiri-<version>-arm64.dmg`, `.tar.gz` | `latest-mac-arm64.json` |
| macOS, Intel | `Kiri-<version>-x86_64.dmg`, `.tar.gz` | `latest-mac-x86_64.json` |
| Windows, x86-64 | `Kiri-<version>-x86_64.msi` | `latest-windows-x86_64.json` |
| Windows, Arm | `Kiri-<version>-arm64.msi` | `latest-windows-arm64.json` |
| Linux, x86-64 | `.deb`, `.rpm`, `.AppImage` | `latest-linux-x86_64.json` |
| Linux, arm64 | `.deb`, `.rpm` | `latest-linux-aarch64.json` |

- **Lite DMG**: `Kiri-Lite-<version>-<arch>.dmg` omits the Docker CLI, Compose and
  buildx. If the Mac has no Docker CLI, the first launch downloads the versions
  pinned in `crates/kiri/src/cli_pins.rs` and verifies their SHA-256.
- **macOS**: the app and DMGs are signed with a Developer ID and notarized.
  `kiri update` verifies the SHA-256 and signature of a release, then installs it.
- **Windows**: updates are installed from the Kiri window.
- **Linux**: `kiri update --check` reports new versions. Install the new package to
  update.
- **After 14 days without opening the window** (macOS and Windows): Kiri downloads
  the newest release at the next launch and requests confirmation before
  restarting. Disable this in Settings › About, or with
  `kiri update --when-away off`.

See [RELEASES.md](../RELEASES.md) for the build process and verification commands.

## Company certificates

Kiri trusts the operating system's root certificates and a bundled Mozilla root set.
This applies to pulls, pushes, `docker login`, update checks, CLI and Grype
downloads, and Kiri Share. A registry signed by a company root certificate works
when the operating system trusts that certificate.

- **macOS**: Kiri reads the user, admin and system trust settings. To trust a root
  certificate:
  `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem`
- **Linux**: Kiri reads the system CA bundle, for example in `/etc/ssl/certs`.
- **Windows**: the engine runs in WSL 2 and cannot read the Windows certificate store.
  While Kiri runs, it copies the current user's trusted roots (including machine and
  Group Policy roots) and the distrusted certificates to the engine, at engine start
  and every minute. The engine keeps them for its next start. To trust a root
  certificate: `certutil -user -addstore Root ca.cer`. Kiri Share reads the current
  user's Windows store directly.

### Distrusted certificates

A root certificate distrusted by an administrator stays distrusted, even if the
Mozilla set contains it:

- **macOS**: certificates set to "Never Trust" in the user or admin trust settings.
  The system domain is not read.
- **Windows**: certificates in the Disallowed store, and bundled roots disabled for
  Server Authentication in `ROOT`. This covers Kiri Share and pulls in the engine.
  - A reissued copy of a distrusted self-issued root, with the same subject and
    public key, is also distrusted. A distrusted cross-certificate does not affect
    the self-signed root that shares its key.
  - Only the engine in WSL accepts Windows roots, and only from Kiri on Windows.
    Requests from containers and other WSL distributions are refused.
- **Linux**: there is no list of distrusted certificates. A Mozilla root removed from
  the system bundle, for example with `!` in `/etc/ca-certificates.conf`, is still
  trusted through the bundled set.

Kiri does not check online revocation (CRL or OCSP).

### Overrides

- **`SSL_CERT_FILE` and `SSL_CERT_DIR`** replace the system store as the source of
  additional roots, as in OpenSSL. The Mozilla set stays active, so these variables
  cannot restrict trust to a private CA. Kiri logs a warning, and a company CA
  trusted only in the system store is no longer trusted.
- **`KIRI_TLS_ROOTS=webpki`** trusts only the bundled Mozilla set. It also ignores the
  administrator's distrust settings.
- **`KIRI_SHARE_CA`** names a PEM file of additional roots for a Kiri Share edge only. A
  file that cannot be parsed is an error.

The app and the daemon do not read your shell environment. Set variables as follows,
then restart Kiri:

- **macOS**: `launchctl setenv KIRI_TLS_ROOTS webpki`
- **Linux**: run `sudo systemctl edit kiri`, add
  `Environment=KIRI_TLS_ROOTS=webpki` under `[Service]`, then run
  `sudo systemctl restart kiri`.

## Known issues

### amd64 containers fail with `exec format error` on Apple silicon

The `hvf` backend does not support Rosetta. Select the `vz` backend and install
Rosetta, as described in [macOS VM backends](#macos-vm-backends).

### USB devices disconnect while a Mac sleeps

macOS disconnects USB devices during sleep, so a device such as `/dev/ttyACM0` is
unavailable to containers until the Mac wakes. Kiri then reattaches it. Kiri does not
prevent sleep. For unattended work, run `caffeinate -s` while on power, or enable
"Prevent automatic sleeping when the display is off" in System Settings (Battery ›
Options on a laptop, Energy on a desktop).

### `--add-host name:host-gateway` fails with a docker-container builder

buildx returns `host-gateway is not supported by the docker-container driver` for
every builder created with `--driver docker-container`, including Docker's. Use one
of these instead:

- The `docker` driver on Kiri's socket, which supports `host-gateway`.
- An explicit address: `198.19.248.254` on macOS, or the default bridge gateway on
  Linux and Windows. Print the gateway with
  `docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}'`.
- `DOCKER_BUILDKIT=0`. Kiri then resolves `host-gateway` itself.

### Multi-platform builds cannot be loaded directly

`docker build --platform linux/amd64,linux/arm64` fails with `docker exporter does
not currently support exporting manifest lists`. Build each platform separately, or
write an OCI archive with `-o type=oci,dest=image.tar` and load it with
`docker load -i image.tar`.

### BuildKit reports `not found` when a registry is unreachable

If the builder cannot reach a registry, for example because DNS fails, BuildKit
reports `failed to resolve source metadata for <image>: <image>: not found`, even if
the image was already pulled.

BuildKit queries Kiri's image mirror first. The mirror serves only images that exist
in no registry (built, loaded, committed or retagged) and returns 404 for others.
When the registry then fails, BuildKit reports the mirror's 404 instead of the
network error. The builder uses the default bridge, so test DNS from there:

```sh
docker run --rm alpine nslookup registry-1.docker.io
```

### SMB volumes are not supported on macOS

The guest kernel has no CIFS client, so local volumes with
`driver_opts: {type: cifs}` fail to mount.

### Forge does not build from Git sources

`kiri build https://.../project.git` and Dockerfiles containing `ADD <git address>`
use BuildKit. `kiri build` prints the reason.

### ICMP can fail with shared NAT on macOS

This affects the `vz` backend with shared NAT. On some macOS 15 and later
configurations, macOS Internet Sharing drops ICMP echo packets from the VM while TCP
and DNS work ([#1413](https://github.com/libracoder/kiri/issues/1413)). Switch to
userspace NAT with `kiri vm set --userspace-nat on`, then `kiri engine restart`.

Userspace NAT relays ICMP echo itself. When shared NAT is off, or a VPN route or
network extension is active, Kiri relays IPv4 echo requests through the Mac.

### A stale fontconfig cache can block the Linux window

On some Ubuntu-based desktops, stale files in `~/.cache/fontconfig` cause WebKitGTK
to loop before it renders the window. If the page has not loaded after 5 seconds,
`kiri ui` logs a warning to `~/.kiri/logs/ui.log` and restarts the window with an
isolated cache in `~/.kiri/cache/ui`. Your files are not deleted, and `kiri doctor`
reports the active workaround.

To fix the cache for all applications, run `fc-cache -rf`. Kiri stops using the
isolated cache when the user cache changes.
