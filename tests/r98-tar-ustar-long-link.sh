#!/bin/bash
# tar --format=ustar with a link target over 100 bytes does as GNU tar 1.35:
# "TARGET: link name is too long; not dumped", yet the symlink or hard link
# member is written with the target cut to 100 bytes, and tar exits 2 (the
# builtin left the member out). --format=v7 takes a target of exactly 100
# bytes (GNU's limit there is 100, not 99).
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-ustar-link.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
t120=$(printf 't%.0s' {1..120}) q100=$(printf 'q%.0s' {1..100}) l60=$(printf 'l%.0s' {1..60}) m50=$(printf 'm%.0s' {1..50})
mkdir -p "z/$l60/$m50"; echo 1 > "z/$l60/$m50/f"; ln "z/$l60/$m50/f" z/h; ln -s "$t120" z/s; ln -s "$q100" z/v
find z -exec touch -h -d @1700000000 {} +
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1" 2>&1; echo "rc=$?"; }
field() { dd if="$1" bs=1 skip=$(( $2 * 512 + $3 )) count="$4" 2>/dev/null | tr -d '\0'; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
R='--sort=name --mtime=@1700000000 --owner=0 --group=0 --numeric-owner'
check 'ustar: not dumped, status 2' \
  $'tar: z/'"$l60/$m50"$'/f: link name is too long; not dumped\ntar: '"$t120"$': link name is too long; not dumped\ntar: Exiting with failure status due to previous errors\nrc=2' \
  "$(B "tar --format=ustar $R -cf u.tar z/$l60 z/h z/s")"
# Blocks: z/l60/ z/l60/m50/ z/l60/m50/f (+1 data) z/h z/s
check 'ustar: hard link member kept' "1|z/h|z/$l60/${m50:0:37}" "$(field u.tar 4 156 1)|$(field u.tar 4 0 100)|$(field u.tar 4 157 100)"
check 'ustar: symlink member kept' "2|z/s|${t120:0:100}" "$(field u.tar 5 156 1)|$(field u.tar 5 0 100)|$(field u.tar 5 157 100)"
check 'v7: a 100-byte target fits' 'rc=0' "$(B "tar --format=v7 $R -cf v.tar z/v")"
check 'v7: target stored' "$q100" "$(field v.tar 0 157 100)"
G=$(command -v -p tar)
if [[ -n $G ]] && "$G" --version 2>/dev/null | grep -q 'GNU tar'; then
  $G --format=ustar $R -cf gu.tar "z/$l60" z/h z/s 2>/dev/null
  cmp -s gu.tar u.tar && ok 'ustar bytes as GNU tar' || no 'ustar bytes as GNU tar'
  $G --format=v7 $R -cf gv.tar z/v && cmp -s gv.tar v.tar && ok 'v7 bytes as GNU tar' || no 'v7 bytes as GNU tar'
else
  echo "  (no GNU tar: byte comparison not run)"
fi
echo "r98-tar-ustar-long-link: $pass passed, $fail failed"
(( fail == 0 ))
