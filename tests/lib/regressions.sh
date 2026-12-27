# shellcheck shell=sh
# Which bug a check guards, from tests/regressions/*.tsv (or tests/regressions.tsv).
# Sourced by the suites; their t and code helpers call kiri_guard NAME on a
# failure, which prints, for a listed check, a line such as
#
#     guards: #621  a container start hung for ever when it ran beside docker system df
#
# and nothing for any other check.

if [ -z "${KIRI_REGRESSIONS:-}" ]; then
  _kiri_reg_root=$(cd "$(dirname -- "$0")" && pwd)
  if [ -d "$_kiri_reg_root/regressions" ]; then
    KIRI_REGRESSIONS=$_kiri_reg_root/regressions
  else
    KIRI_REGRESSIONS=$_kiri_reg_root/regressions.tsv
  fi
fi

kiri_guard() {
  if [ -d "$KIRI_REGRESSIONS" ]; then
    for _kiri_reg_f in "$KIRI_REGRESSIONS"/*.tsv; do
      [ -f "$_kiri_reg_f" ] && [ -r "$_kiri_reg_f" ] || continue
      awk -F '\t' -v n="$1" '$1 == n { printf "    guards: %s  %s\n", $2, $3 }' "$_kiri_reg_f"
    done
    return 0
  fi
  [ -f "$KIRI_REGRESSIONS" ] && [ -r "$KIRI_REGRESSIONS" ] || return 0
  awk -F '\t' -v n="$1" '$1 == n { printf "    guards: %s  %s\n", $2, $3 }' "$KIRI_REGRESSIONS"
}
