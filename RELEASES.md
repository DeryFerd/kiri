# How Kiri releases are built

Kiri releases are built from the source in this repository. A private release repository
contains the build workflows and upload scripts, but no Kiri source code. This page
describes the build process and how to verify a download.

## Why release builds are private

Release builds need credentials: an Apple Developer ID, and the token that uploads to
download.runkiri.com. Public CI runs code from any pull request, so machines that hold these
credentials do not run public jobs.

## Release process

1. A maintainer tags a version in this repository as `vX.Y.Z` and signs the tag.
2. The private release repository checks out this repository at that tag with a read-only
   key. It makes one change: it sets the version in `Cargo.toml` from the tag.
3. It runs the build scripts from this repository:

   | Platform | Build | Checks before release |
   |----------|-------|-----------------------|
   | macOS | `cargo xtask guest`, `cargo xtask release`, `cargo xtask dmg` | `scripts/release-gate-mac.py`, then Apple notarization |
   | Linux | `scripts/ci/linux-build.sh`: `.deb`, `.rpm`, and AppImage with `.zsync` | `packaging/linux/test-host.sh` |
   | Windows | `cargo xtask msi`, run by [release-windows.yml](.github/workflows/release-windows.yml) in this repository | See [Windows installer](#windows-installer) |

4. The files are uploaded to download.runkiri.com. The update feeds and website change only
   after the macOS, Linux and Windows files are all available.

The upload scripts are private because they contain storage and signing configuration. They
only upload and check files.

### macOS release gate

`python3 scripts/release-gate-mac.py target/Kiri.app` runs on Apple silicon hardware. It:

- checks the bundled guest assets, the repair and resize tools in the initramfs, the ext4
  template superblock and the code signature
- starts the packaged app in an isolated folder under `/tmp` and runs `tests/disk-grow.py`
- writes a JSON receipt when all checks pass

The app is then notarized with `xcrun notarytool`.

### Linux package test

`packaging/linux/test-host.sh` installs the packages on Ubuntu and Fedora and runs
containers with them. A build that fails to install or run is not released.

### Dependencies

Rust dependencies are locked in `Cargo.lock`. The Docker CLI, Compose, buildx and
`kiri-forge` are downloaded at the versions and SHA-256 checksums pinned in
`crates/kiri/src/cli_pins.rs`.

## Build machines

macOS and Linux releases are built on dedicated machines that the maintainers control. These
machines never run jobs from this public repository.

### Windows installer

The Windows installer is built in this repository on GitHub-hosted runners. SignPath
Foundation, which provides the signing certificate, signs only files built that way.

1. [release-windows.yml](.github/workflows/release-windows.yml) builds the installer from the
   release tag and submits a signing request to SignPath. The signing key stays with
   SignPath.
2. A maintainer approves the request in SignPath. Approval can take longer than a GitHub job
   may run, so the first workflow does not wait for it.
3. A maintainer runs
   [release-windows-collect.yml](.github/workflows/release-windows-collect.yml) on the same
   tag. It downloads the signed installer and its update feed entry.
4. The private release repository uploads both files with the macOS and Linux builds.

## Verify a download

### macOS

`Kiri.app` is signed with a Developer ID and notarized by Apple:

```sh
codesign --verify --deep --strict -v /Applications/Kiri.app
spctl -a -vv /Applications/Kiri.app
```

### Linux

Each release includes `SHA256SUMS-linux` next to its packages:

```sh
sha256sum -c --ignore-missing SHA256SUMS-linux
```

### Windows

Authenticode signing through SignPath Foundation is being set up. Until it is in place, the
installer is unsigned and Windows SmartScreen shows a warning before it runs.

### Updates

Kiri checks the SHA-256 of each update against the release feed before installing it. On
macOS, it also requires the new app to be signed by the same Developer ID team as the running
app.

On Linux, Kiri does not update itself. `kiri update --check` reports whether a new version is
available. Packages update through the system's package manager, and the AppImage through
zsync.

## Build a release yourself

The build code is in `xtask/`, `scripts/` and `packaging/`, so you can build any tag. See
[docs/development.md](docs/development.md).

Builds are not yet byte-for-byte reproducible, so your files will differ from the published
ones. Reproducible Linux packages are planned.

## Report a problem

If a download does not match its checksum or signature, or you suspect that a release was
modified, report it privately as described in [SECURITY.md](SECURITY.md).
