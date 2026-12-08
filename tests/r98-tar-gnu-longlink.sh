#!/bin/bash
# The gnu and oldgnu formats' ././@LongLink header as GNU tar 1.35 writes
# it: owner and group names those of uid and gid 0 (empty with
# --numeric-owner; the builtin always wrote "root"); and in oldgnu the
# member header's name field, after a long name record, holds 99 bytes and
# a NUL (it held 100).
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-longlink.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
long=$(printf 'n%.0s' {1..110})
mkdir z; echo 1 > "z/$long"; touch -d @1700000000 "z/$long" z
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1"; }
field() { dd if="$1" bs=1 skip=$(( $2 * 512 + $3 )) count="$4" 2>/dev/null | tr -d '\0'; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
u0=$(awk -F: '$3 == 0 { print $1; exit }' /etc/passwd 2>/dev/null)
g0=$(awk -F: '$3 == 0 { print $1; exit }' /etc/group 2>/dev/null)
R='--sort=name --mtime=@1700000000 --owner=0 --group=0'
for f in gnu oldgnu; do
  B "tar --format=$f $R -cf $f.tar z"
  # Blocks: z/, the LongLink header, its data, the member.
  check "$f: LongLink header" "././@LongLink|L|$u0|$g0" "$(field $f.tar 1 0 100)|$(field $f.tar 1 156 1)|$(field $f.tar 1 265 32)|$(field $f.tar 1 297 32)"
  B "tar --format=$f $R --numeric-owner -cf $f-n.tar z"
  check "$f --numeric-owner: LongLink names empty" '|' "$(field $f-n.tar 1 265 32)|$(field $f-n.tar 1 297 32)"
done
check 'gnu: member name field 100 bytes' "z/${long:0:98}" "$(field gnu.tar 3 0 100)"
check 'oldgnu: member name field 99 bytes' "z/${long:0:97}" "$(field oldgnu.tar 3 0 100)"
G=$(command -v -p tar)
if [[ -n $G ]] && "$G" --version 2>/dev/null | grep -q 'GNU tar'; then
  for f in gnu oldgnu; do
    for n in '' --numeric-owner; do
      $G --format=$f $R $n -cf g.tar z && B "tar --format=$f $R $n -cf b.tar z"
      cmp -s g.tar b.tar && ok "$f $n bytes as GNU tar" || no "$f $n bytes as GNU tar"
    done
  done
else
  echo "  (no GNU tar: byte comparison not run)"
fi
echo "r98-tar-gnu-longlink: $pass passed, $fail failed"
(( fail == 0 ))
