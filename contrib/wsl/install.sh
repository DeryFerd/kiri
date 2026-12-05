#!/bin/sh
# Kiri on Windows: run inside a WSL2 distro, as root, from the directory that
# holds the Linux build (cargo xtask windows; x86-64, or arm64 with --arch arm64):
#   wsl -d Ubuntu -u root sh ./install.sh [--with-docker-cli]
# Containers run on WSL2's Linux kernel. The daemon serves its unix socket
# only; kiri-win.exe carries the Windows docker CLI's connections to it over
# `kiri bridge` (see ../windows/kiri.ps1). It is not served on TCP: WSL's
# localhost relay drops half-closes, which `docker run` needs.
set -eu

usage="usage: sh ./install.sh [--with-docker-cli]"
with_cli=0
[ "${KIRI_INSTALL_DOCKER_CLI:-}" = 1 ] && with_cli=1
for arg in "$@"; do
  case "$arg" in
    --with-docker-cli) with_cli=1 ;;
    -h|--help|help) echo "$usage"; exit 0 ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
done

root=${KIRI_INSTALL_ROOT:-}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$root/usr/local/bin"
install -m 755 "$here/kiri" "$here/kiri-init" "$root/usr/local/bin/"
if [ -x "$here/kiri-forge" ]; then
  install -m 755 "$here/kiri-forge" "$root/usr/local/bin/"
elif [ ! -e "$root/usr/local/bin/kiri-forge" ] && [ ! -L "$root/usr/local/bin/kiri-forge" ]; then
  ln -s kiri "$root/usr/local/bin/kiri-forge"
fi
if [ ! -e "$root/usr/local/bin/kfg" ] && [ ! -L "$root/usr/local/bin/kfg" ]; then
  ln -s kiri-forge "$root/usr/local/bin/kfg"
fi

has_group() {
  if [ -n "$root" ]; then
    grep -q "^$1:" "$root/etc/group" 2>/dev/null
  elif command -v getent >/dev/null 2>&1; then
    getent group "$1" >/dev/null 2>&1
  else
    grep -q "^$1:" /etc/group 2>/dev/null
  fi
}

sock_group=""
if has_group docker; then
  sock_group=docker
else
  if [ -z "$root" ] && ! has_group kiri; then
    groupadd --system kiri 2>/dev/null || addgroup -S kiri 2>/dev/null || true
  fi
  if has_group kiri; then
    sock_group=kiri
  fi
fi

if [ -d "${KIRI_SYSTEMD_DIR:-$root/run/systemd/system}" ]; then
  mkdir -p "$root/etc/systemd/system"
  {
    cat <<'UNIT'
[Unit]
Description=Kiri container engine
Documentation=https://runkiri.com
After=network-online.target docker.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/kiri daemon
Environment=KIRI_SOCKET=/run/kiri/docker.sock
UNIT
    [ -n "$sock_group" ] && printf 'Environment=KIRI_SOCKET_GROUP=%s\n' "$sock_group"
    cat <<'UNIT'
Environment=HOME=/var/lib/kiri-daemon
Delegate=yes
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
KillMode=mixed
Restart=on-failure
ExecStartPost=-/bin/sh -c '[ -e /etc/kiri/no-docker-sock ] || [ "$$(readlink /run/docker.sock)" = /run/kiri/docker.sock ] || [ -e /run/docker.sock ] || [ -L /run/docker.sock ] || ln -s /run/kiri/docker.sock /run/docker.sock'
ExecStopPost=-/bin/sh -c '[ "$$(readlink /run/docker.sock)" != /run/kiri/docker.sock ] || rm -f /run/docker.sock'
RuntimeDirectory=kiri
RuntimeDirectoryMode=0755
StateDirectory=kiri-daemon
StateDirectoryMode=0700
UMask=0027

[Install]
WantedBy=multi-user.target
UNIT
  } > "$root/etc/systemd/system/kiri.service"
  chmod 644 "$root/etc/systemd/system/kiri.service"
  systemctl daemon-reload
  systemctl enable kiri
  systemctl restart kiri
else
  # No systemd in this distro: start Kiri when WSL boots it.
  mkdir -p "$root/run/kiri" "$root/var/lib/kiri-daemon" "$root/etc"
  chmod 755 "$root/run/kiri"
  chmod 700 "$root/var/lib/kiri-daemon"
  if ! grep -q 'kiri daemon' "$root/etc/wsl.conf" 2>/dev/null; then
    printf '\n[boot]\ncommand = HOME=/var/lib/kiri-daemon nohup /usr/local/bin/kiri daemon >/var/log/kiri.log 2>&1 &\n' >> "$root/etc/wsl.conf"
  fi
  if [ -z "$root" ]; then
    pkill -f '/usr/local/bin/kiri daemon' 2>/dev/null || true
    HOME=/var/lib/kiri-daemon nohup /usr/local/bin/kiri daemon >/var/log/kiri.log 2>&1 &
  fi
fi

if [ "$with_cli" = 1 ]; then
  if [ -n "$root" ]; then
    HOME="${HOME:-/var/lib/kiri-daemon}" "$root/usr/local/bin/kiri" install-cli --if-missing --root "$root"
  else
    HOME=/var/lib/kiri-daemon /usr/local/bin/kiri install-cli --if-missing
  fi
fi

echo "Kiri runs in WSL on /run/kiri/docker.sock"
