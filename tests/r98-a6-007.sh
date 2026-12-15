#!/bin/bash
# r98-a6-007: pax -w -o no-failed-read-warning (bashy-box's tar.sh passes it
# for tar --warning=no-failed-read) leaves out the "Warning: Cannot open"
# that -o ignore-failed-read prints for a file or directory it cannot read,
# as GNU tar 1.35 does; the status stays 0 and the rest is archived (as in
# GNU tar, not the directory that cannot be read). Unreadable files need a
# user other than root.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a6-007.XXXXXX") || exit 1
trap 'chmod -R u+rwx "$d" 2>/dev/null; rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable pax' >/dev/null 2>&1; then
  echo 'SKIP: no pax builtin'; exit 0
fi
[[ $(id -u) != 0 ]] || { echo 'SKIP: root reads unreadable files'; exit 0; }
cd "$d" || exit 1
mkdir -p d/closed; echo 1 > d/a; echo 2 > d/locked; chmod 000 d/locked d/closed
# stderr lines joined with '|', then the status.
R() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable pax; $1" 2>&1 >/dev/null | tr '\n' '|'
      echo "rc=${PIPESTATUS[0]}"; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
P='BASHOS_PAX_AS=tar pax -w -o sort:=name'

check 'ignore-failed-read warns' \
  'tar: d/closed: Warning: Cannot open: Permission denied|tar: d/locked: Warning: Cannot open: Permission denied|rc=0' \
  "$(R "$P -o ignore-failed-read -f z.tar d")"
check 'no-failed-read-warning is quiet' 'rc=0' \
  "$(R "$P -o ignore-failed-read -o no-failed-read-warning -f z.tar d")"
list=$("$bash" --noprofile --norc -c 'enable pax; pax -f z.tar' | sed 's,/$,,' | LC_ALL=C sort | tr '\n' ' ')
check 'the readable members are archived' 'd d/a ' "$list"
check 'without ignore-failed-read it is an error' \
  'tar: d/closed: Cannot open: Permission denied|tar: d/locked: Cannot open: Permission denied|rc=1' \
  "$(R "$P -o no-failed-read-warning -f z.tar d")"
echo "r98-a6-007: $pass passed, $fail failed"
(( fail == 0 ))
