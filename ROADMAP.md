# Roadmap

This page summarizes the current state of `main` and the next milestone. Plans are
tied to versions, not dates, and can change. Fixes for reported problems usually take
priority over new features.

- [Milestones](https://github.com/libracoder/kiri/milestones): issues and pull
  requests in each release.
- [Release notes](docs/releases): changes in each published release.
- [RELEASES.md](RELEASES.md): how releases are built and verified.

To request a feature, [open an issue](https://github.com/libracoder/kiri/issues/new/choose).
To support an existing request, add a 👍 reaction to its issue.

## Latest release: 0.3.4

[Release notes](docs/releases/0.3.4.md)

- GPU passthrough (beta) with `--gpus` and CDI on macOS, Windows and Linux, and a
  Kubernetes 1.37 DRA plugin.
- Faster macOS bind mounts, with `chown` and `chgrp` preserved across VM restarts.
- Opt-in nested virtualization, Hypervisor.framework backend and userspace NAT on
  macOS.
- Built-in `docker-credential-osxkeychain`.
- Docker Engine API 1.48.

## Merged on `main` since 0.3.4

These changes will ship in the next release:

- **macOS VM backend.** Hypervisor.framework (`hvf`) is the default on Apple silicon
  with macOS 15 or later. Virtualization.framework (`vz`) remains the default on other
  Macs and when nested virtualization is enabled. `kiri vm set --vmm auto|hvf|vz`
  selects the backend. amd64 containers on Apple silicon require `vz`.
- **VM performance.** Block and shared folder I/O runs outside the vCPU threads, and VM
  threads request the performance cores (`kiri vm set --fast-cores on|off`).
- **State storage.** Daemon state is stored in `state.db` and the image index in
  `images.db`, both `redb` databases. Existing JSON files are migrated automatically.
- **Windows credentials.** Kiri includes `docker-credential-wincred`.
- **Security hardening.** Changes cover `cri.sock` access control, plugin secrets, guest
  relay limits, Linux cgroup delegation, bridge and `--internal` network isolation,
  build URL fetches, `KIRI_HOST_LOOPBACK=off` and local domain routing.

See [docs/features.md](docs/features.md) for details.

## Next milestone: 0.4.0

The [0.4.0 milestone](https://github.com/libracoder/kiri/milestone/8) covers
[Coolify](https://coolify.io) support:

- **Run Coolify with Kiri as its container engine.** The engine issues found in testing
  are closed: images with 60 or more layers
  ([#253](https://github.com/libracoder/kiri/issues/253)), `--pid host` and
  `docker builder prune` with an idle builder
  ([#471](https://github.com/libracoder/kiri/issues/471)), and unpublished `EXPOSE`
  ports in `docker inspect`
  ([#492](https://github.com/libracoder/kiri/issues/492)).
- **Deploy a project from Kiri to a Coolify server.**
