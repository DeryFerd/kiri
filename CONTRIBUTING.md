# Contributing to Kiri

Issues and pull requests are welcome. This page covers what to agree on first, how to
test a change, and the checks that every pull request must pass.

## Before you start

- **Larger changes**: open an issue and agree on the approach before writing code. A
  change that adds a dependency, a background process or startup time needs a clear
  justification.
- **Bug reports**: include the Kiri version, the operating system, the exact commands and
  their output, as the issue form asks. A report that cannot be reproduced, or that is
  based only on reading the code, may be closed until it is shown on a real machine.
- **Open pull requests**: keep at most three open at a time. Additional ones, and larger
  changes without an agreed issue, are closed. You can reopen them later, one at a time.
- **Security**: report vulnerabilities privately, as described in
  [SECURITY.md](SECURITY.md).

## Build and test

```sh
cargo xtask host      # target/release/kiri, signed with the virtualization entitlement
cargo test            # unit tests
tests/e2e.sh          # Docker compatibility suite, against a running `kiri daemon`
```

On macOS, run the daemon from a binary built with `cargo xtask host`. A binary built with
plain `cargo build` lacks the virtualization entitlements and cannot start the VM.

The macOS guest must be built once with `cargo xtask kernel`, `cargo xtask disk` and
`cargo xtask guest`. See [docs/development.md](docs/development.md) for all build tasks and
the architecture.

### End-to-end tests

`tests/e2e.sh` runs on macOS, Linux and WSL 2, and detects the system from the engine. It
removes only the containers, networks and volumes that it creates.

From a source tree, the suite refuses to run against the engine in `~/.kiri`, which is
usually the installed one. Either select a development app's Docker context
(built with `cargo xtask app-dev`), or set `E2E_USE_DOT_KIRI=1` to test `~/.kiri`.

| Variable | Effect |
|----------|--------|
| `KIRI_TEST_ONLY='^udp-'` | Runs only the checks whose names match |
| `KIRI_TEST_STRICT=1` | Fails, instead of skipping, a check whose requirements are missing |
| `KIRI_TEST_REGISTRY` | Registry for test images. The default is `public.ecr.aws/docker/library` |

When you write a check:

- Mark it `only mac` if it covers a feature that exists on one system, such as Finder or
  Rosetta.
- Mark it `needs ...` if it requires something the machine may lack, such as a terminal,
  buildx, an amd64 emulator or a kernel module. The summary counts skips by reason.
- If the correct result differs by system, such as the default bridge's nameserver, state
  the expected result for each one.

On macOS, amd64 container checks are skipped under the `hvf` backend, which does not
support Rosetta. To run them, start the daemon with `KIRI_VMM=vz`.

### Test images

The suites do not pull from Docker Hub, because its anonymous limit applies to a whole
network. Images come from `KIRI_TEST_REGISTRY`, with `mirror.gcr.io/library` as the
fallback, and are tagged with their plain names, so later runs download nothing.

The image list is in `tests/lib/images.sh`. `python3 tests/lib/check-images.py` fails when
a script uses an image that is not listed. `tests/e2e.sh` ends by printing the Docker Hub
allowance used during the run. The expected value is 0, although other machines on the same
network also count towards it.

### Regression checks

Every bug fix adds a check that fails without the fix and passes with it. Record it in
the matching file under `tests/regressions/` (`daemon.tsv`, `suites.tsv`, `ui.tsv`,
`linux-init.tsv`, `vmm.tsv`, `image.tsv`, `windows.tsv`, `cli.tsv`, or `kernel.tsv`,
kept sorted by check name) with the issue or pull request and one line that describes the
failure. The check can be:

- a named check in a `tests/*.sh` script, such as `tests/e2e.sh`, `tests/linux-host.sh` or
  `tests/stress.sh`
- a window test in `tests/ui/`
- a Rust test
- a guest kernel patch

`python3 tests/lib/check-regressions.py` fails when the table names a check that does not
exist.

### Stress and WSL-shaped tests

`tests/stress.sh` runs concurrent operations, such as container starts during
`docker system df` and `rm -f` during `docker run --rm`. It takes two to five minutes. To
extend it, set `KIRI_STRESS_ROUNDS` and `KIRI_STRESS_SECONDS`.

`tests/wsl-shape.sh` runs the DNS checks on a Linux host configured like WSL 2, with the
resolver on its own address on `lo`. It changes the host's configuration and restores it
afterwards, so use a dedicated test host:

```sh
sudo KIRI_TEST_ALLOW_HOST_CHANGES=1 KIRI_ENGINE_RESTART='...' tests/wsl-shape.sh
```

## Changes to Forge

Forge, Kiri's image builder, is developed in
[kiri-forge](https://github.com/libracoder/kiri-forge). Kiri bundles it as a separate
executable. The version and the SHA-256 for each platform are pinned in
`crates/kiri/src/cli_pins.rs`.

Submit builder changes to that repository. After a Forge release, update the pins here. The
code that connects Forge to the engine is in this repository; see
[Images and builds](docs/development.md#images-and-builds).

### Image builder test data

Some tests compare Forge with BuildKit by using recorded golden vectors. They are the
`convert`, `copy_golden`, `dockerfile_instructions`, `dockerfile_parser`,
`dockerfile_shell` and `golden_context` tests in kiri-forge, and
`crates/kiri/tests/golden_run.rs` in this repository.

The data is in a separate repository with restricted access. Without it, these tests print
`SKIPPED: needs the builder test data (run scripts/fetch-test-data.sh)` and pass. All other
tests run normally.

Maintainers with access run `scripts/fetch-test-data.sh`. It uses their Git credentials and
checks out the commit pinned in `tests/test-data.pin` into `tests/data-cache/`, which Git
ignores.

| Setting | Purpose |
|---------|---------|
| `KIRI_TEST_DATA_URL` | Address of the data repository. Alternatively, copy `tests/test-data.local.example` to `tests/test-data.local`, which Git ignores |
| `KIRI_TEST_DATA` | A folder that contains `golden/` and `wire/`. It takes precedence over `tests/data-cache/` |
| `KIRI_TEST_DATA_REQUIRED=1` | Fails, instead of skipping, when the data is missing. CI in this repository does not set it |

`golden_run.rs` also requires a running engine that was built with
`cargo build --features build-test-routes` and started with `KIRI_BUILD_PORTS_TEST=1`.
Release builds do not include these routes. Set `KIRI_GOLDEN_SOCKET` to the engine's socket
and, if needed, `KIRI_GOLDEN_REGISTRY` to a local registry (default `localhost:5000`).

If a change needs new data, first update the data repository with a new signed tag. Then
update the pin in the same pull request as the code.

## Platform parity

Every feature ships on macOS, Windows and Linux together.

- Submit a feature as one pull request for all three systems, built and tested on each of
  them before it is merged.
- Do not hide a feature from a system, or from release builds, with a condition such as
  `if (WIN)` or `flavor::dev()`. Wording may differ by system ("Show in Finder"), and so may
  internals such as contexts and update URLs. The features that the window offers may not.
- `python3 scripts/ui-test.py` must pass. Its parity test opens the window as each system
  and fails on any difference that `tests/ui/parity-allow.txt` does not explain. New entries
  in that file need a maintainer's approval. On Linux, set `CHROME` to the path of Chrome or
  Chromium.

## Performance limits

The Speed check builds `main` and the pull request, then runs both engines side by side on
one machine. It fails when a result exceeds both the relative and the absolute limit in
`scripts/perf.py`:

| Measurement | Relative limit | Absolute limit |
|-------------|----------------|----------------|
| `docker run` | 10% | 0.5 ms |
| API ping | 15% | 0.05 ms |
| Container list | 15% | 0.1 ms |
| Daemon memory, idle | 10% | 2 MiB |
| Daemon memory, after runs | 10% | 4 MiB |
| System calls per container | 10% | 50 |

The check also compares binary sizes. Its summary contains the full table. To run it on
Linux, build both versions with `cargo xtask linux`, then run:

```sh
scripts/perf-run.sh <main build> <your build> <work folder>
```

## Pull requests

- Limit each pull request to one change. Describe what it does and why.
- Run `cargo fmt`, `cargo clippy` and the tests.
- After changing Rust dependencies or bundled tool versions, run `scripts/ci/notices.sh` and
  commit the updated `NOTICE`.
- On your first pull request, sign the [Contributor License Agreement](CLA.md) when CLA
  Assistant asks for it.

CI selects test jobs from the changed files. It also enforces these rules:

- Each issue that the pull request closes with a keyword such as `Fixes #123` must have an
  entry in `tests/regressions/`. A maintainer can waive this with the
  `no-regression-needed` label.
- A unit test must not skip silently when a `KIRI_TEST_*` variable is missing.

Contributions are licensed under Apache-2.0, as described in the [README](README.md) and the
Contributor License Agreement.
