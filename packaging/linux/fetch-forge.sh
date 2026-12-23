#!/bin/bash
# The standalone kiri-forge both Linux packages bundle as /usr/bin/kiri-forge,
# at the version and SHA-256s pinned in crates/kiri/src/cli_pins.rs
# (FORGE_VERSION, FORGE_LINUX_X86_64, FORGE_LINUX_AARCH64), or at the latest
# published release when KIRI_FORGE_LATEST=1 (verified against SHA256SUMS and,
# when KIRI_FORGE_GPG_KEY is set and gpg is available, SHA256SUMS.asc):
#   packaging/linux/fetch-forge.sh <bindir> [cache-dir] [x86_64|aarch64]
# Leaves <bindir>/kiri-forge, verified, for packaging/linux/build.sh.
set -euo pipefail
dir=$1 cache=${2:-${XDG_CACHE_HOME:-$HOME/.cache}/kiri-linux-cli} arch=${3:-x86_64}
case $arch in
  x86_64) p=FORGE_LINUX_X86_64 ;;
  aarch64) p=FORGE_LINUX_AARCH64 ;;
  *) echo "arch must be x86_64 or aarch64" >&2; exit 1 ;;
esac
root=$(cd "$(dirname "$0")/../.." && pwd)
pins=$root/crates/kiri/src/cli_pins.rs
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [ "${KIRI_FORGE_LATEST:-0}" = "1" ]; then
  feed_url="https://download.runkiri.com/latest-forge-linux-$arch.json?v=$(date +%s)"
  feed=$(curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 "$feed_url") \
    || { echo "could not fetch $feed_url" >&2; exit 1; }
  v=$(printf '%s\n' "$feed" | sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' | head -1)
  sum=$(printf '%s\n' "$feed" | sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{64\}\)".*/\1/p' | head -1)
  [ -n "$v" ] && [ -n "$sum" ] || { echo "invalid forge feed from $feed_url" >&2; exit 1; }
  name=kiri-forge-$v-linux-$arch.tar.gz
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 \
    -o "$work/SHA256SUMS" "https://download.runkiri.com/forge/$v/SHA256SUMS" \
    || { echo "could not download forge $v SHA256SUMS" >&2; exit 1; }
  if [ -n "${KIRI_FORGE_GPG_KEY:-}" ] && [ -f "$KIRI_FORGE_GPG_KEY" ] && command -v gpg >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 \
      -o "$work/SHA256SUMS.asc" "https://download.runkiri.com/forge/$v/SHA256SUMS.asc" \
      || { echo "could not download forge $v SHA256SUMS.asc" >&2; exit 1; }
    mkdir -p "$work/gpg" && chmod 700 "$work/gpg"
    GNUPGHOME="$work/gpg" gpg --batch --quiet --import "$KIRI_FORGE_GPG_KEY"
    GNUPGHOME="$work/gpg" gpg --batch --quiet --verify "$work/SHA256SUMS.asc" "$work/SHA256SUMS" \
      || { echo "PGP signature check failed for kiri-forge $v SHA256SUMS" >&2; exit 1; }
  fi
  grep -qx "$sum  $name" "$work/SHA256SUMS" \
    || { echo "forge $v feed sha256 for $name does not match SHA256SUMS" >&2; exit 1; }
else
  v=$(sed -n 's/^pub const FORGE_VERSION: &str = "\([^"]*\)";.*/\1/p' "$pins" | tr -d '\r')
  sum=$(sed -n "s/^pub const $p: (&str, &str) = (FORGE_VERSION, \"\([0-9a-f]*\)\");.*/\1/p" "$pins" | tr -d '\r')
  [ -n "$v" ] && [ -n "$sum" ] || { echo "no FORGE_VERSION or $p pin in $pins" >&2; exit 1; }
  name=kiri-forge-$v-linux-$arch.tar.gz
fi

mkdir -p "$dir" "$cache"
dir=$(cd "$dir" && pwd)
f=$cache/$name
if [ ! -f "$f" ]; then
  # HTTPS only, redirects included; a failed download leaves no .part behind.
  # The .part is this process's own, as CI jobs on one machine share the cache.
  if ! curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 -o "$f.$$.part" "https://download.runkiri.com/forge/$v/$name"; then
    rm -f "$f.$$.part"
    echo "could not download https://download.runkiri.com/forge/$v/$name" >&2
    exit 1
  fi
  mv "$f.$$.part" "$f"
fi
echo "$sum  $f" | sha256sum -c --quiet - || { echo "$name does not match the expected SHA-256; delete $f and retry" >&2; exit 1; }
tar xzf "$f" -C "$work" kiri-forge || { echo "$name has no kiri-forge" >&2; exit 1; }
install -m 755 "$work/kiri-forge" "$dir/kiri-forge"
echo "$dir: kiri-forge $v ($arch)"
