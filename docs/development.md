# Development

How to build Kiri from source, run it, and find your way around its architecture.

## Build

Building requires Rust. The kernel and disk template also require a Docker engine,
which can be Kiri: `DOCKER_CONTEXT=kiri cargo xtask kernel`.

```sh
cargo xtask kernel    # guest/out/Image
cargo xtask disk      # guest/out/data.img (sparse 64 GiB ext4 template)
cargo xtask guest     # guest/out/initramfs.cpio
cargo xtask host      # target/release/kiri, signed with the virtualization entitlement
```

The signature carries the entitlements that both macOS VM backends require. A binary
built with plain `cargo build` cannot start the VM.

### Development builds

`cargo xtask app-dev <feature>` builds `target/dev/Kiri <Feature>.app`, a separate
Kiri installation with its own engine and state. It compiles the host with
`[profile.fast]`, which is optimized, parallel and incremental. A first build takes
about 30 seconds, and later builds take a few seconds. The binary is larger and
slightly slower than a release build. The `app` and `release` tasks and the speed
checks use `[profile.release]`.

The Docker CLI, Compose, buildx and `kiri-forge` are downloaded at the versions pinned
in `crates/kiri/src/cli_pins.rs` and verified by SHA-256 on every build. The cache is
shared between checkouts, in `~/Library/Caches/kiri-build/cli` on macOS (override with
`KIRI_CLI_CACHE`). To bundle a local Forge build instead, set `KIRI_FORGE_BIN` to its
path.

### Linux

`cargo xtask linux` builds the static Linux engine (`kiri` and `kiri-init`) in a Rust
container and writes it to `target/linux/release`. `cargo xtask linux-dev` uses
`[profile.fast]` and writes to `target/linux/fast`.

### Intel Macs

Add `--arch x86_64` to `kernel`, `guest`, `host`, `app`, `dmg` or `release`. Install the
targets first:

```sh
rustup target add x86_64-apple-darwin x86_64-unknown-linux-musl
```

This produces:

- an x86-64 guest in `guest/out/x86_64` (a `bzImage`, cross-compiled on Apple silicon)
- the host binary for `x86_64-apple-darwin`
- `target/intel/Kiri.app`, with Intel builds of the Docker CLI, Compose and buildx
- `Kiri-<version>-x86_64.dmg` and `.tar.gz`, with the feed `latest-mac-x86_64.json`

Kiri ships one app per architecture, because a universal app would contain two copies of
the Docker tools. Intel Macs run amd64 images natively and refuse images without an amd64
variant.

### Windows

| Task | Output |
|------|--------|
| `cargo xtask windows-dev` | Development bundle in `target/kiri-windows-x86_64`: a debug `kiri-win.exe`, and the engine built with `[profile.fast]` |
| `cargo xtask windows` | Release bundle in the same folder |
| `cargo xtask msi` | Release bundle and installer |

`cargo run -p kiri-win` uses the bundle automatically. Add `--arch arm64` to any of these
tasks for Windows on Arm (`target/kiri-windows-aarch64`, `Kiri-<version>-arm64.msi`). To
test it in a VM on a Mac, see [testing-windows-arm.md](testing-windows-arm.md).

## Run from source

```sh
./target/release/kiri daemon &      # serves ~/.kiri/run/docker.sock; the VM boots on first use
docker context create kiri --docker host=unix://$HOME/.kiri/run/docker.sock
docker --context kiri run --rm alpine echo hello
docker buildx create --name kiri-build --driver docker-container \
  --driver-opt default-load=true --use kiri    # for docker build
./target/release/kiri bench         # compares Kiri, OrbStack and Docker Desktop
E2E_USE_DOT_KIRI=1 SOAK=600 tests/e2e.sh   # all checks, then a 600-run leak test
```

Docker commands are available through `kiri` (`kiri run`, `kiri ps`, `kiri exec`,
`kiri logs`, `kiri build`, `kiri compose up`). They always use Kiri's socket, regardless
of the selected Docker context. `kiri raw run|pull|images|rmi` boots its own guest and
does not use the daemon.

On macOS, Kiri stores images and the VM disk in `~/Library/Application Support/Kiri`
(override with `KIRI_DATA_DIR`), and daemon state in `~/.kiri`. It does not modify
`/usr/local/bin/docker`.

### Select a VM backend

On a Mac that supports both backends, test changes to VM, networking or shared folder
code with each one:

```sh
KIRI_VMM=hvf ./target/release/kiri daemon   # Hypervisor.framework
KIRI_VMM=vz ./target/release/kiri daemon    # Virtualization.framework
```

`KIRI_VMM` overrides the `vmm` key in `~/.kiri/vm.json`. `kiri vm status` prints the
configured and running backends. `tests/e2e.sh` skips amd64 container checks under
`hvf`, which does not support Rosetta. See
[macOS VM backends](features.md#macos-vm-backends) for the selection rules.

### VM disk and swap

The macOS VM starts with a sparse 64 GiB data disk. To change the size, use Settings ›
Resources (`"disk_gb"` in `~/.kiri/vm.json`), or set `KIRI_DISK_GB` for the daemon:

```sh
KIRI_DISK_GB=128 ./target/release/kiri daemon
```

The change applies at the next VM start. Kiri extends the backing file before it opens
the disk, and the guest grows ext4 online before it starts containers. Existing data is
preserved, and a disk never shrinks. The added capacity uses space on the Mac only as it
is written. Linux and WSL 2 use the host's storage instead of a disk image.

The VM keeps a swap file at `/var/lib/kiri/swapfile` on the same disk. The default size is
1 GiB. Change it in Settings › Resources (`"swap_mib"` in `~/.kiri/vm.json`, `0` disables
swap) or with `KIRI_SWAP_MIB`. Freed swap is discarded, so it uses space on the Mac only
while in use.

After building the host and guest, `python3 tests/disk-grow.py` checks disk growth and
data preservation in a disposable VM.

### `/var/run/docker.sock`

Kiri links `/var/run/docker.sock` to its own socket only on request, through
`kiri setup --docker-socket` or the administrator prompt for `*.kiri.local` names. It
also installs `/Library/LaunchDaemons/dev.kiri.docker-socket.plist`, which restores the
link after a restart. Kiri never replaces a socket owned by another engine.

## Architecture

```
kiri CLI ─────────┐
kiri UI ──────────┼─ ~/.kiri/run/docker.sock ─► kiri daemon ── vsock ──► guest agent (PID 1)
docker, compose ──┘    Docker Engine API        owns the VM              clone3 → container
                                                     │
                                                Kiri Forge (kiri build)
```

The diagram shows macOS. On Linux and in WSL 2 there is no VM: the daemon starts the
agent as a host process and connects to it over a Unix socket. `kiri build` uses
Kiri Forge; see [Images and builds](#images-and-builds).

### macOS VM

`crates/kiri-vmm` provides two backends. `resolve_vmm_backend` in
`crates/kiri-vmm/src/lib.rs` selects one from the `vmm` setting, host support and the
nested virtualization setting.

- **`hvf`** (`src/hvf/`): Kiri's own virtual machine monitor on Hypervisor.framework, for
  Apple silicon with macOS 15 or later. It uses the hardware GICv3 and implements
  virtio console, RNG, block, vsock, balloon, network and shared folder devices.
  - Block I/O runs on one worker thread and shared folder I/O on a pool of four, so
    blocking host calls do not stall vCPUs.
  - Freed guest pages are returned to macOS while the VM runs.
  - With `fast_cores` enabled, vCPU and device threads run at
    `QOS_CLASS_USER_INITIATED` (`src/qos.rs`).
- **`vz`** (`src/apple.rs`): Apple Virtualization.framework, called through objc2. It
  supports Rosetta, which is shared over virtiofs and registered with `binfmt_misc`, and
  nested virtualization.

`src/usernet.rs` is the userspace NAT: Ethernet, ARP, DHCP, ICMP, UDP and TCP over
unprivileged macOS sockets. `hvf` always uses it. With `vz` it is optional and replaces
macOS shared NAT.

### Guest kernel

`guest/kernel/` contains the configuration and patches for a Linux 6.18 kernel of about
10 MB, built from `allnoconfig`. The patches include changes for:

- virtio reset latency, large TCP segments and checksums
- virtiofs ownership, metadata caching, directory listing and POSIX ACL behavior
- inotify events for changes made on the Mac
- per-network-namespace socket buffer sysctls
- Rosetta compatibility

Each patch file documents the problem it addresses.

### Guest agent and containers

- **Agent** (`crates/kiri-init`): a static Rust binary of about 900 KB that runs as PID 1
  in the VM. A single `poll()` loop serves the host, reaps children, forwards container
  output, relays ports, answers DNS and runs DHCP. Long operations such as `docker cp`
  run in forked children.
- **Containers**: one `clone3` call creates the namespaces and places the process in its
  cgroup (`CLONE_INTO_CGROUP`). The agent then mounts overlayfs, calls `pivot_root`, and
  applies capabilities and a seccomp filter. It configures networking directly with
  rtnetlink and nf_tables messages. Kiri does not use runc, a shim or dockerd.

### Images and builds

- **Images** (`crates/kiri-image`): the daemon pulls and pushes images on the host, then
  streams layers to the guest, which unpacks them.
- **Forge**: `kiri build` runs builds through a `kiri-forge worker` process.
  `crates/kiri/src/forge_mgr.rs` manages the process and its updates, `forge_rpc.rs`
  implements the protocol, and `daemon/buildports.rs` provides Forge with the engine's
  step runner, layer store and base images.
- **BuildKit** (`daemon/builder.rs`): runs in a privileged Kiri container, which starts on
  demand and stops when idle.

### Persistent state

The daemon and image store use [redb](https://github.com/cberner/redb), an embedded
copy-on-write key-value database.

| File | Code | Contents |
|------|------|----------|
| `state.db` | `crates/kiri/src/daemon/statedb.rs` | Containers, networks, volumes, volume sizes |
| `images.db` | `crates/kiri-image/src/imagedb.rs` | Image index, guest store ID |

- **Migration**: legacy JSON files are read once, recorded with a SHA-256 fingerprint, and
  never modified. After a downgrade and a second upgrade, new legacy records are merged
  without restoring records deleted in the database.
- **Recovery**: a damaged database is copied to `<name>.corrupt-*` with mode `0600` and
  replaced atomically. Unreadable rows are exported before removal. On read-only storage,
  recovery and writes are deferred.
- **Concurrency**: only the daemon opens `state.db`. Several `kiri` processes can open
  `images.db`, which falls back to exclusive opens under a lock file on file systems
  without byte-range locks.

## Layout

| Path | Contents |
|------|----------|
| `crates/kiri` | The `kiri` binary: daemon, Docker API, CLI, window and benchmarks |
| `crates/kiri-vmm` | macOS VM backends (`hvf`, `vz`), userspace NAT, and the Linux agent process |
| `crates/kiri-init` | Guest PID 1, agent and container runtime |
| `crates/kiri-proto` | Host to guest wire protocol (`no_std`, no allocation per message) |
| `crates/kiri-image` | Image references, registry client, blob store, image index and archives |
| `crates/kiri-api-proto` | Generated containerd, CRI and kubelet gRPC types |
| `crates/kiri-share-proto` | Kiri Share protocol types |
| `crates/kiri-win` | Windows application: window, named pipe API relay and WSL management |
| `crates/kiri-zstd` | zstd support |
| [kiri-forge](https://github.com/libracoder/kiri-forge) | Forge, in a separate repository. Kiri bundles the version pinned in `crates/kiri/src/cli_pins.rs` |
| `guest/kernel` | Guest kernel configuration and patches |
| `tests/e2e.sh` | End-to-end checks through the `docker` CLI, with an optional leak test (`SOAK=N`) and Kubernetes checks (`K8S=1`) |
| `tests/linux-host.sh` | Linux host checks, run in a privileged container |
| `tests/stress.sh` | Concurrency and load checks |
| `tests/apparmor-probes.sh` | Compares AppArmor behavior between Kiri and Docker Engine |
| `tests/finder-mount.sh` | Checks that the Finder mount at `~/Kiri` covers only an empty folder or its own previous mount |
| `tests/regressions/` | Maps each regression check to its issue, split by area (`*.tsv`) |
| `tests/test-data.pin` | Pinned commit of the image builder test data. See [CONTRIBUTING.md](../CONTRIBUTING.md#image-builder-test-data) |
| `contrib/` | systemd unit, and WSL 2 and Windows install scripts |
| `installer/windows` | Windows MSI (WiX 5) |
| `packaging/` | Linux packages: `kiri`, `kiri-lite`, `kiri-ui` and AppImage |
| `xtask` | Build tasks |
| `bench/results.json` | Benchmark results |
| `brand/` | Logos and brand assets |

## VM crash recovery

### Logs

The daemon writes the guest's serial console, including kernel oopses, to
`~/.kiri/logs/guest-console.log`. Development apps use their own state folder. The log and
its two rotations (`.1`, `.2`) are limited to 1 MiB each. The files are private, credential
patterns are redacted, and lines longer than 16 KiB are omitted. The daemon log names this
file when the VM stops unexpectedly.

Automatic crash reports do not include this log. A report that you create with
`kiri diag report` contains up to its last 200 lines, redacted.

### Restart behavior

After a guest crash, Kiri boots a new VM if containers with the `always` or
`unless-stopped` policy were running. It restarts those containers and increments their
`RestartCount`. Containers with the `no` or `on-failure` policy, and containers that never
ran, are not restarted.

- **Backoff**: consecutive crashes delay the restart from 100 ms up to one minute. The
  delay resets after a VM runs for ten seconds. A failed boot is retried with the same
  limit.
- **Cancellation**: stopping, killing or removing a container cancels its pending restart.
  Stopping Kiri cancels all of them, and starting Kiri resumes them.

### VM replacement

Kiri confirms that the previous VM has stopped before a new one opens the data disk. It
waits up to ten seconds for a normal shutdown, then up to ten seconds for a forced stop. If
neither is confirmed, the replacement is blocked and retried with backoff. Container
lifecycle locks are not held during this wait.

On Linux, each agent process has its own socket directory, so cleanup of an old connection
cannot remove the sockets of its successor.

### Test

`vm_loss_live_recovers_without_a_request` tests recovery with a real VM. It is ignored by
default. Run its signed test binary with:

- an isolated `HOME`
- `KIRI_DATA_DIR` set to a folder that contains `alpine:latest` and no containers
- `KIRI_GUEST_DIR` set to matching guest assets
- `KIRI_LIVE_VM_RECOVERY=1`

The test force-stops only the VM that it creates.
