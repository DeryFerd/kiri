#!/bin/sh
# `kiri machine shell` where the engine runs in an AppArmor namespace of its
# own, as in an LXC container (#1556): LXC puts everything in the container
# under "<its profile>//&:<its namespace>:unconfined", so a process that looks
# unconfined in there is still checked against the profile of a container it
# opens. This gives a second engine such a label without LXC.
#
#   sh apparmor-namespace.sh KIRI IMAGE    as root, where policy may be loaded;
#                                          IMAGE is in the engine DOCKER_HOST names
#
# Prints "skip: <why>" where the kernel has no AppArmor or it can't be set up,
# else what create, an exec without and one with a terminal said. The second
# engine has mount and network namespaces of its own and shares nothing with
# the first.
kiri=$1 img=$2
fs=/sys/kernel/security/apparmor
[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] || { echo "skip: no AppArmor on this kernel"; exit 0; }
[ -d $fs ] || mount -t securityfs none /sys/kernel/security 2>/dev/null
[ -d $fs/policy/namespaces ] || { echo "skip: AppArmor's files are not here"; exit 0; }
command -v apparmor_parser >/dev/null || { echo "skip: no apparmor_parser"; exit 0; }
outer="kiri-test-outer-$$" ns="kiri-test-ns-$$" tmp=$(mktemp -d)
loaded_outer=0 created_ns=0
profile() {
  echo "profile $outer flags=(attach_disconnected, mediate_deleted) {"
  printf '  %s,\n' file network unix capability mount remount umount pivot_root signal ptrace dbus 'change_profile -> **'
  echo "}"
}
clean() {
  [ "$created_ns" = 1 ] && rmdir "$fs/policy/namespaces/$ns" 2>/dev/null
  [ "$loaded_outer" = 1 ] && profile | apparmor_parser -R -K 2>/dev/null
  rm -rf "$tmp"
}
trap clean EXIT
profile | apparmor_parser -r -K 2>"$tmp/err" || { echo "skip: no policy can be loaded here: $(head -1 "$tmp/err")"; exit 0; }
loaded_outer=1
mkdir "$fs/policy/namespaces/$ns" || { echo "skip: no AppArmor namespace can be made here"; exit 0; }
created_ns=1
docker save -o "$tmp/image.tar" "$img" || exit 1
cat > "$tmp/run.sh" <<X
mkdir -p /var/lib/kiri /run/kiri
mount -t tmpfs t /var/lib/kiri && mount -t tmpfs t /run/kiri && mount -t tmpfs t /root && ip link set lo up || exit 1
export HOME=/root DOCKER_HOST=unix:///root/.kiri/run/docker.sock
unset KIRI_SOCKET
"$kiri" daemon > "$tmp/daemon.log" 2>&1 & p=\$!
for i in \$(seq 80); do docker version >/dev/null 2>&1 && break; sleep 0.25; done
docker load -q -i "$tmp/image.tar" >/dev/null
export KIRI_SOCKET=/root/.kiri/run/docker.sock # else the CLI may pick the first engine's
"$kiri" machine create lxc --image "$img" 2>&1
echo "profile=\$(docker inspect -f '{{.AppArmorProfile}}' machine-lxc)"
echo "uid=\$("$kiri" machine shell lxc -- id -u 2>&1 < /dev/null)"
echo "tty=\$(docker exec -t machine-lxc tty 2>&1 | tr -d '\r')"
docker rm -f machine-lxc >/dev/null 2>&1
kill \$p; wait \$p 2>/dev/null
X
# "exec": the label is taken by the sh started next.
unshare --mount --propagation private --net --fork sh -c "printf 'exec $outer//&:$ns:unconfined' > /proc/self/attr/apparmor/exec && exec sh '$tmp/run.sh'" | tr '\n' ' '
echo
