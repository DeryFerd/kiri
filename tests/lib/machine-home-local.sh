#!/bin/sh
# A machine made with `--home local` (#976), as the user running this. Prints
# one line of facts for tests/e2e.sh and tests/linux-host.sh to compare:
#
#   sh tests/lib/machine-home-local.sh KIRI IMAGE NAME
#
#   fs=own        $HOME is on the machine's own root, not a shared folder
#   owner=me      and belongs to the machine's user
#   case=one,two  a.h and A.h are two files there
#   start=home    the shell starts in it from the host's home
#   folder=seen,kept   a host folder is at its path, and the shell stays in it
#   restart=one,two    the files are still there after a stop and a start
#
# Something else than the wanted word is what was found instead.
kiri=$1 img=$2 m="${3}-$$"
in_machine() { "$kiri" machine shell "$m" -- "$@" < /dev/null 2>&1 | tr -d '\r'; }
created=0
d=
clean() { [ "$created" = 1 ] && "$kiri" machine delete "$m" > /dev/null 2>&1; [ -z "$d" ] || rm -rf "$d"; }
trap clean EXIT
"$kiri" machine create "$m" --image "$img" --home local > /dev/null || exit 1
created=1
# A folder under the homes folder machines share: root's own home is not.
case $HOME in /Users/* | /home/*) base=$HOME ;; *) base=/home ;; esac
d=$(mktemp -d "$base/.kiri-machine-home.XXXXXX") && touch "$d/host-file" || exit 1
cd || exit 1
# shellcheck disable=SC2016 # expanded in the machine
home=$(in_machine sh -c 'echo "$HOME"')
start=$(in_machine pwd)
[ "$start" = "$home" ] && start=home
# shellcheck disable=SC2016
facts=$(in_machine sh -c '
  t=$(df -T "$HOME" | tail -n 1 | tr -s " " | cut -d" " -f2)
  [ "$(stat -c %d "$HOME")" = "$(stat -c %d /)" ] && [ "$t" != virtiofs ] && t=own
  o=$(stat -c %u "$HOME"); [ "$o" = "$(id -u)" ] && o=me
  echo one > "$HOME/a.h"; echo two > "$HOME/A.h"
  echo "fs=$t owner=$o case=$(cat "$HOME/a.h"),$(cat "$HOME/A.h")"')
# shellcheck disable=SC2016
seen=$(in_machine sh -c '[ -f "$1/host-file" ] && echo seen || echo missing' _ "$d")
kept=$(cd "$d" && in_machine pwd)
[ "$kept" = "$d" ] && kept=kept
"$kiri" machine stop "$m" && "$kiri" machine start "$m" || exit 1
# shellcheck disable=SC2016
again=$(in_machine sh -c 'echo "$(cat "$HOME/a.h"),$(cat "$HOME/A.h")"')
echo "$facts start=$start folder=$seen,$kept restart=$again"
