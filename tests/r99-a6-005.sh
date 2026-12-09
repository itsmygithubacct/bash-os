#!/bin/bash
# r99-a6-005: tar -u (BASHOS_PAX_AS=tar pax -w -a -u, as bashy-box's tar.sh
# runs it) does not append a directory again only because its mtime
# changed: GNU tar 1.35 never re-adds an archived directory and weighs the
# entries under it one by one. A new or newer file is still appended, a new
# subdirectory is appended once, and plain pax -u keeps comparing times.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a6-005.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable pax' >/dev/null 2>&1; then
  echo 'SKIP: no pax builtin'; exit 0
fi
cd "$d" || exit 1
umask 022
P() { timeout -k 2 20 "$bash" --noprofile --norc -c 'enable pax; pax "$@"' pax "$@"; }
TP() { BASHOS_PAX_AS=tar P -o sort:=name "$@"; }
# The member names of ARCHIVE, space-separated.
L() { P -f "$1" | tr '\n' ' '; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }

mkdir -p d/s; echo 1 > d/a; touch -d 2020-01-01 d/a d/s d
TP -w -b 10240 -f a.tar d
echo 2 > d/b
TP -w -a -u -b 10240 -f a.tar d; rc=$?
check 'a new file appends only itself' 'd/ d/a d/s/ d/b rc=0' "$(L a.tar)rc=$rc"
TP -w -a -u -b 10240 -f a.tar d
check 'a second -u appends nothing' 'd/ d/a d/s/ d/b ' "$(L a.tar)"
echo 3 > d/s/c
TP -w -a -u -b 10240 -f a.tar d
check 'a file in a changed subdirectory' 'd/ d/a d/s/ d/b d/s/c ' "$(L a.tar)"
touch -d 2030-01-01 d/a
TP -w -a -u -b 10240 -f a.tar d
check 'a newer file is appended again' 'd/ d/a d/s/ d/b d/s/c d/a ' "$(L a.tar)"
mkdir d/n
TP -w -a -u -b 10240 -f a.tar d
TP -w -a -u -b 10240 -f a.tar d
check 'a new subdirectory is appended once' 'd/ d/a d/s/ d/b d/s/c d/a d/n/ ' "$(L a.tar)"

# Plain pax -u still appends a directory newer than its archived copy.
mkdir -p p; echo 1 > p/a; touch -d 2020-01-01 p/a p
P -w -f b.tar p
touch -d 2030-01-01 p
P -w -a -u -f b.tar p
check 'plain pax -u compares the directory time' 'p p/a p ' "$(L b.tar)"
echo "r99-a6-005: $pass passed, $fail failed"
(( fail == 0 ))
