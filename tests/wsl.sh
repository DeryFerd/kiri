#!/bin/bash
# Kiri for Windows, without Windows: copies target/kiri-windows-x86_64 (what
# `cargo xtask windows` makes) into an x86-64 Ubuntu container standing in
# for the WSL2 distro, runs its install.sh as a Windows user would, then
# drives the engine from a second container with only the docker CLI,
# standing in for Windows. The daemon serves only its unix socket (on
# Windows, kiri-win.exe reaches it through `kiri bridge`), so the second
# container shares the socket's directory. On Apple Silicon use aarch64:
# Rosetta runs the x86-64 build but has no clone3, which every container
# start needs (WSL2's kernel has it). What this cannot cover: WSL2's own
# kernel, and kiri-win.exe's relay. Usage: tests/wsl.sh [x86_64|aarch64]
set -u
D=${D:-docker}
ARCH=${1:-x86_64}
case $ARCH in x86_64) PLATFORM=linux/amd64 ;; aarch64) PLATFORM=linux/arm64 ;; *) echo "usage: $0 [x86_64|aarch64]"; exit 2 ;; esac
DIR=$(cd "$(dirname "$0")/.." && pwd)/target/kiri-windows-$ARCH
[ -x "$DIR/kiri" ] || { echo "build first: cargo xtask windows (--arch arm64 for aarch64)"; exit 1; }
SOCK=/var/lib/kiri-daemon/.kiri/run
# The containers' and volumes' name prefix: another runs a second copy beside this one.
W=${W:-kiri-wsl}
$D rm -f $W $W-cli >/dev/null 2>&1
$D volume rm $W-run $W-lib $W-store >/dev/null 2>&1
# Images come from KIRI_TEST_REGISTRY (tests/lib/images.sh), never from Docker
# Hub: here ubuntu (for $PLATFORM) and alpine, in the engine under test once it answers.
# shellcheck source=SCRIPTDIR/lib/images.sh
. "$(dirname "$0")/lib/images.sh"
kiri_seed_images --platform $PLATFORM ubuntu:24.04 || echo "wsl: ubuntu:24.04 ($PLATFORM) could not be fetched"
kiri_seed_images alpine:latest || echo "wsl: alpine could not be fetched"
# WSL's disk is ext4; this container's own root is overlayfs, which can't be
# an overlay's upper layer, so Kiri's state goes on volumes, as in
# linux-host.sh.
$D run -d --name "$W" --platform $PLATFORM --privileged --tmpfs /run -v $W-run:$SOCK \
  -v $W-lib:/var/lib/kiri -v $W-store:/var/lib/kiri-daemon/.local/share/kiri ubuntu:24.04 sleep infinity >/dev/null
$D exec $W mkdir -p /tmp/kiri-windows
$D cp "$DIR/kiri" $W:/tmp/kiri-windows/kiri >/dev/null
$D cp "$DIR/kiri-init" $W:/tmp/kiri-windows/kiri-init >/dev/null
$D cp "$DIR/install.sh" $W:/tmp/kiri-windows/install.sh >/dev/null
$D exec $W sh -c 'cd /tmp/kiri-windows && sh ./install.sh'
$D run -d --name $W-cli --network container:$W -v $W-run:/kiri alpine sh -c 'apk add -q docker-cli curl >/dev/null 2>&1; sleep infinity' >/dev/null
for _ in $(seq 90); do $D exec $W-cli docker -H unix:///kiri/docker.sock version >/dev/null 2>&1 && break; sleep 1; done
$D cp "$(dirname "$0")/lib/images.sh" $W-cli:/images.sh >/dev/null
$D exec -e KIRI_TEST_REGISTRY="$KIRI_REG" $W-cli sh -c '. /images.sh; export DOCKER_HOST=unix:///kiri/docker.sock; kiri_seed_images $KIRI_IMAGES_WSL' ||
  echo "wsl: an image could not be fetched; the checks that run it will fail"
PASS=0; FAIL=0
t() {
  local name=$1 want=$2; shift 2
  local got; got=$($D exec $W-cli sh -c "export DOCKER_HOST=unix:///kiri/docker.sock; $*" 2>&1 | tr -d '\r')
  if [[ "$got" == *"$want"* ]]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$name" "$want" "$(echo "$got" | head -3)"; fi
}
# No systemd here, so install.sh must have added the WSL boot command.
if $D exec $W grep -q '/usr/local/bin/kiri daemon' /etc/wsl.conf; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); echo "  FAIL boot-entry: no kiri line in /etc/wsl.conf"; fi
t arch "$ARCH" "docker version --format '{{.Server.Arch}}' | sed 's/amd64/x86_64/; s/arm64/aarch64/'"
t hello "Hello from Docker!" "docker run --rm hello-world"
t run "3." "docker run --rm alpine cat /etc/alpine-release"
t internet "Example Domain" "docker run --rm alpine wget -qO- -T 10 http://example.com"
t port "Welcome to nginx" "docker run -d --name web -p 18082:80 nginx:alpine >/dev/null; for i in \$(seq 40); do curl -s localhost:18082 && break; sleep 0.5; done"
t exec "nginx version" "docker exec web nginx -v"
t port-inspect '{"80/tcp":[{"HostIp":"","HostPort":"18082"}]}' "docker inspect -f '{{json .HostConfig.PortBindings}}' web"
# What the registry serves now, for update checkers (#257). Asked of
# KIRI_TEST_REGISTRY, which serves Docker Hub's official images as they are.
t distribution '"mediaType":"application/vnd.oci.image.index.v1+json"' "curl -s --unix-socket /kiri/docker.sock http://d/v1.47/distribution/$KIRI_REG/alpine:3.21/json"
t distribution-missing "404" "curl -s -o /dev/null -w '%{http_code}' --unix-socket /kiri/docker.sock http://d/v1.47/distribution/$KIRI_REG/no-such-image-kiri-test/json"
# A copy into a created container, then its start, mounts the same upper
# dir twice in a row: kernels with overlayfs index on (Arch) refused the
# second with EBUSY (#227). A renamed directory must survive a commit.
t cp-then-start "failed 0" "f=0; for i in 1 2 3 4 5; do id=\$(docker create alpine sleep 30); docker cp /etc/hostname \$id:/f >/dev/null 2>&1 || f=\$((f+1)); docker start \$id >/dev/null 2>&1 || f=\$((f+1)); docker rm -f \$id >/dev/null; done; echo failed \$f"
t commit-renamed-dir "kept" "docker rm -f kiri-rename >/dev/null 2>&1; docker run --name kiri-rename alpine mv /etc/apk /etc/apk2; docker commit kiri-rename kiri-rename-test >/dev/null; docker rm -f kiri-rename >/dev/null; docker run --rm kiri-rename-test sh -c 'test -f /etc/apk2/repositories && echo kept'; docker rmi kiri-rename-test >/dev/null"
# A start that fails once its network is up leaves no name behind (#325).
t failed-start-no-dns "none" "docker network create kiri-dnsfail >/dev/null 2>&1; docker rm -f kiri-dnsbad >/dev/null 2>&1; docker run -d --name kiri-dnsbad --network kiri-dnsfail --sysctl net.ipv4.kiri_no_such_key=1 alpine sleep 60 >/dev/null 2>&1; docker run --rm --network kiri-dnsfail alpine sh -c 'nslookup kiri-dnsbad 2>&1 | grep -qE \"^Address: [0-9.]+\$\" && echo answered || echo none'; docker rm -f kiri-dnsbad >/dev/null 2>&1; docker network rm kiri-dnsfail >/dev/null"
t network-dns "PONG" "docker network create wn >/dev/null 2>&1; docker run -d --name db --network wn redis:7-alpine >/dev/null; sleep 2; docker run --rm --network wn redis:7-alpine redis-cli -h db ping"
t volume "kept" "docker run --rm -v wv:/d alpine sh -c 'echo kept > /d/f' && docker run --rm -v wv:/d alpine cat /d/f"
# A fresh named volume is filled from the image while the container starts.
# `docker run -d` must not return before the container's root is in place, or
# an immediate exec resolves users against the host's /etc/passwd (#311).
t volume-user-ready "passed passed passed" "docker run --name ready-seed alpine sh -c 'adduser -D dev && mkdir /payload && dd if=/dev/zero of=/payload/blob bs=1M count=64' >/dev/null && docker commit -c 'USER dev' ready-seed kiri-test/ready:1 >/dev/null && docker rm -f ready-seed >/dev/null; for i in 1 2 3; do v=ready-vol-\$i; c=\$(docker run -d --mount type=volume,source=\$v,target=/payload kiri-test/ready:1 sleep 60); if docker exec --user dev \$c id >/dev/null 2>&1; then printf 'passed '; else printf 'failed '; fi; docker rm -f \$c >/dev/null; docker volume rm \$v >/dev/null 2>&1; done; docker rmi kiri-test/ready:1 >/dev/null; echo"
# A start that fills a new volume from a big image folder still waits for the
# fill (#311), but the engine keeps serving every other container meanwhile;
# an exec sent to it meanwhile waits for it, a pause, a commit and a
# container joining its network sent meanwhile all finish, and a start that
# fails during the fill is still a start error with a whole volume
# (tests/start-stall.sh).
$D cp "$(dirname "$0")/start-stall.sh" $W-cli:/start-stall.sh >/dev/null
t start-stall-exec "pass:" "sh /start-stall.sh"
t seccomp "Seccomp:	2" "docker run --rm alpine grep Seccomp: /proc/self/status"
t cleanup "web" "docker rm -f web db"
# The agent (kiri-init under the daemon) dies with nobody asking (#50):
# `always` and `unless-stopped` come back by themselves; no policy, or a
# `docker stop`, stays down.
t crash-setup "ok" "for p in always unless-stopped no; do docker run -d --name cr-\$p --restart \$p alpine sleep 1d >/dev/null; done; docker run -d --name cr-user --restart always alpine sleep 1d >/dev/null; docker stop -t 0 cr-user >/dev/null && echo ok"
if $D exec $W sh -c 'kill -9 $(pgrep -x -P "$(pgrep -xo kiri)" kiri-init)'; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); echo "  FAIL crash-kill: no agent to kill"; fi
t crash-recovers "cr-always=true cr-unless-stopped=true cr-no=false cr-user=false" "sleep 4; for c in cr-always cr-unless-stopped cr-no cr-user; do printf '%s=%s ' \$c \$(docker inspect -f '{{.State.Running}}' \$c); done"
# Removing a container the crash stopped, or one never started, deletes its
# writable layer from the engine's disk.
for c in crash created; do
  if [ $c = crash ]; then id=$($D exec $W-cli sh -c 'export DOCKER_HOST=unix:///kiri/docker.sock; id=$(docker inspect -f "{{.Id}}" cr-no); docker rm cr-no >/dev/null; echo $id')
  else id=$($D exec $W-cli sh -c 'export DOCKER_HOST=unix:///kiri/docker.sock; id=$(docker create alpine true); docker cp /etc/hostname $id:/f >/dev/null; docker rm $id >/dev/null; echo $id'); fi
  if [ -n "$id" ] && $D exec $W sh -c "for i in \$(seq 20); do test -e /var/lib/kiri/containers/$id || exit 0; sleep 0.1; done; exit 1"; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); echo "  FAIL $c-rm-frees-layer: ${id:-no id} still on disk"; fi
done
t crash-cleanup "cr-always" "docker rm -f cr-always cr-unless-stopped cr-user"
# A damaged state.db (a crash, a full disk) is kept aside as
# state.db.corrupt-*, docker info warns, and nothing is deleted because of
# the damaged list: no log folder, no writable layer, and no volume, also once
# another container has started and after the next start (#438). The engine is
# restarted as install.sh starts it without systemd.
ST=/var/lib/kiri-daemon/.local/share/kiri
stop_engine() { $D exec "$W" sh -c 'pkill -TERM -x kiri; for i in $(seq 100); do pgrep -x kiri >/dev/null || break; sleep 0.2; done'; }
start_engine() {
  $D exec -d "$W" sh -c 'HOME=/var/lib/kiri-daemon nohup /usr/local/bin/kiri daemon >>/var/log/kiri.log 2>&1'
  for _ in $(seq 60); do $D exec "$W-cli" docker -H unix:///kiri/docker.sock version >/dev/null 2>&1 && break; sleep 1; done
}
in_wsl() { $D exec "$W" sh -c "$1" 2>&1; }
t cj-setup "ok" "docker run --name cj1 -v cjv1:/v alpine sh -c 'echo line-one; echo precious > /data' >/dev/null && docker run --name cj2 -v cjv2:/v alpine sh -c 'echo line-two; echo precious > /data' >/dev/null && echo ok"
CJ_IDS=$($D exec "$W-cli" sh -c "docker -H unix:///kiri/docker.sock inspect -f '{{.Id}}' cj1 cj2" | tr '\n' ' ')
stop_engine
in_wsl "truncate -s 100 $ST/state.db" >/dev/null
start_engine
CJ_KEPT="n=0; for id in $CJ_IDS; do test -d $ST/containers/\$id && test -d /var/lib/kiri/containers/\$id && n=\$((n+1)); done; echo kept \$n"
cj() { local name=$1 want=$2 got; got=$(in_wsl "$3"); if [[ "$got" == *"$want"* ]]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); printf '  FAIL %s\n    want: %s\n    got:  %s\n' "$name" "$want" "$(echo "$got" | head -3)"; fi; }
cj cj-copy-kept "state.db.corrupt-" "ls $ST"
t cj-info-warns "state.db.corrupt-" "docker info --format '{{json .Warnings}}'"
cj cj-nothing-deleted "kept 2" "$CJ_KEPT"
t cj-run "ran" "docker run --rm alpine true && echo ran"
cj cj-nothing-deleted-after-run "kept 2" "$CJ_KEPT"
# While the store is damaged, neither a prune nor an unforced volume removal
# deletes volumes.
CJ_VOLS="n=0; for v in cjv1 cjv2; do test -d /var/lib/kiri/volumes/\$v && n=\$((n+1)); done; echo volumes \$n"
t cj-prune-refused "were not pruned" "docker volume prune -af 2>&1"
cj cj-prune-kept-volumes "volumes 2" "$CJ_VOLS"
t cj-volume-rm-refused "was not removed" "docker volume create cjv-keep >/dev/null && docker volume rm cjv-keep 2>&1"
t cj-volume-rm-kept-volumes "cjv-keep" "docker volume ls -q"
stop_engine; start_engine
t cj-run-after-restart "ran" "docker run --rm alpine true && echo ran"
cj cj-next-start-deletes-nothing "kept 2" "$CJ_KEPT"
t cj-cleanup "done" "docker rm -f cj1 cj2 >/dev/null 2>&1; docker volume rm -f cjv-keep cjv1 cjv2 >/dev/null 2>&1; echo done"
in_wsl "for id in $CJ_IDS; do rm -rf $ST/containers/\$id /var/lib/kiri/containers/\$id; done; rm -rf /var/lib/kiri/volumes/cjv1 /var/lib/kiri/volumes/cjv2; rm -f $ST/state.db.corrupt-*" >/dev/null
stop_engine; start_engine
# Docker's insecure-registries and registry-mirrors in the engine's own
# ~/.kiri/daemon.json (#329, #611, #118), set through `kiri registry` in the
# distro, where kiri-win.exe runs the CLI: a plain-HTTP registry at this
# distro's address (not loopback) is refused until listed, then pulled from
# and pushed to; a Docker Hub image only a plain-HTTP mirror has pulls
# through the mirror.
RIP=$(in_wsl "hostname -I | cut -d' ' -f1" | tr -d '\r ')
KR="HOME=/var/lib/kiri-daemon /usr/local/bin/kiri registry"
t insecure-setup "ok" "docker rm -f kiri-reg >/dev/null 2>&1; docker run -d --name kiri-reg -p 5055:5000 registry:2 >/dev/null; for i in \$(seq 60); do curl -s -o /dev/null localhost:5055/v2/ && break; sleep 0.25; done; for r in team/alp:1 library/kiri-mirror-only:1; do docker tag alpine localhost:5055/\$r && docker push -q localhost:5055/\$r >/dev/null && docker rmi localhost:5055/\$r >/dev/null || exit; done; echo ok"
t insecure-http-unlisted-refused "refused" "docker pull $RIP:5055/team/alp:1 >/dev/null 2>&1 && echo pulled || echo refused"
cj insecure-cli-add "$RIP:5055" "$KR insecure add $RIP:5055"
t insecure-http-pull "Downloaded newer image" "docker pull $RIP:5055/team/alp:1 2>&1"
t insecure-http-push "pushed" "docker tag alpine $RIP:5055/team/pushed:1 && docker push $RIP:5055/team/pushed:1 >/dev/null 2>&1 && curl -s localhost:5055/v2/team/pushed/tags/list | grep -q '\"1\"' && echo pushed"
cj insecure-cli-remove "no insecure registries" "$KR insecure remove $RIP:5055"
t insecure-removed-refused "refused" "docker rmi $RIP:5055/team/alp:1 >/dev/null 2>&1; docker pull $RIP:5055/team/alp:1 >/dev/null 2>&1 && echo pulled || echo refused"
cj mirror-cli-add "http://$RIP:5055" "$KR insecure add $RIP:5055 >/dev/null; $KR mirror add http://$RIP:5055"
t mirror-http-pull "Downloaded newer image" "docker pull kiri-mirror-only:1 2>&1"
t mirror-docker-info "http://$RIP:5055/" "docker info 2>/dev/null | sed -n '/Registry Mirrors/,/^ [A-Z]/p'"
cj insecure-cleanup "no registry mirrors" "$KR mirror remove http://$RIP:5055; rm -f /var/lib/kiri-daemon/.kiri/daemon.json"
t insecure-cleanup-reg "done" "docker rm -f kiri-reg >/dev/null 2>&1; echo done"
$D rm -f $W $W-cli >/dev/null
$D volume rm $W-run $W-lib $W-store >/dev/null 2>&1
echo "$PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
