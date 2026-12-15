#!/bin/bash
# tar --format=posix names a member's extended header as GNU tar 1.35 does:
# "%d/PaxHeaders/%f" built from the name the file was found under, before
# --transform ("z" stays z/PaxHeaders/a under s,^z,ZZ,), with %d made
# safe as a member name unless -P ("../t//z/a" gives t//z/PaxHeaders/a).
# A root operand has no last component: "./PaxHeaders" without -P,
# "//PaxHeaders" with it. Expected names are GNU tar 1.35's.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-xhdr.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
mkdir -p t/z/a; echo 1 > t/z/a/f; touch -d @1700000000 t/z/a/f t/z/a t/z
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1"; }
# The 'x' header names of ARCHIVE, '|'-separated.
xnames() {
  python3 - "$1" <<'PY'
import sys
d = open(sys.argv[1], 'rb').read(); o = 0; out = []
while o + 512 <= len(d) and d[o:o+512] != bytes(512):
    h = d[o:o+512]; size = int(h[124:136].split(b'\0')[0] or b'0', 8)
    if h[156:157] == b'x': out.append(h[:100].split(b'\0')[0].decode('latin1'))
    o += 512 + (size + 511) // 512 * 512
print('|'.join(out))
PY
}
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
command -v python3 >/dev/null || { echo 'SKIP: no python3'; exit 0; }
# --owner over ustar's 7 octal digits gives every member a uid record.
P='--format=posix --sort=name --mtime=@1700000000 --owner=3000000 --group=0 --numeric-owner --pax-option=delete=atime,delete=ctime'

(cd t && B "tar $P --transform=s,^z,ZZ, -cf ../a.tar z")
check 'transformed member: header named from the file name' './PaxHeaders/z|z/PaxHeaders/a|z/a/PaxHeaders/f' "$(xnames a.tar)"
(cd t && B "tar $P --transform=s,^z,ZZ, -cf ../b.tar ./z")
check './z operand' './PaxHeaders/z|./z/PaxHeaders/a|./z/a/PaxHeaders/f' "$(xnames b.tar)"
(cd t/z && B "tar $P -cf ../../c.tar ../z/a/f" 2>/dev/null)
check '../ prefix is dropped from %d' 'z/a/PaxHeaders/f' "$(xnames c.tar)"
(cd t && B "tar $P -cf ../d.tar .//z//a/f")
check 'doubled slashes inside the name are kept' './/z//a/PaxHeaders/f' "$(xnames d.tar)"
(cd t && B "tar $P --no-recursion -cf ../e.tar /" 2>/dev/null)
check '/ without -P' './PaxHeaders' "$(xnames e.tar)"
(cd t && B "tar $P -P --no-recursion -cf ../f.tar /")
check '/ with -P' '//PaxHeaders' "$(xnames f.tar)"
(cd t && B "tar $P -P -cf ../g.tar $d/t/z/a/f")
want="$d/t/z/a/PaxHeaders/f"; check 'absolute name with -P' "${want:0:100}" "$(xnames g.tar)"
(cd t && B "tar $P -cf ../h.tar $d/t/z/a/f" 2>/dev/null)
want="${d#/}/t/z/a/PaxHeaders/f"; check 'absolute name without -P' "${want:0:100}" "$(xnames h.tar)"

# Byte comparison with GNU tar, a long name giving the extended header.
G=$(command -v -p tar)
if [[ -n $G ]] && "$G" --version 2>/dev/null | grep -q 'GNU tar'; then
  long=$(printf 'l%.0s' {1..110}); mkdir -p "t/z/$long"; touch -d @1700000000 "t/z/$long" t/z
  R='--format=posix --sort=name --mtime=@1700000000 --owner=0 --group=0 --numeric-owner --pax-option=delete=atime,delete=ctime'
  (cd t && $G $R --transform=s,^z,ZZ, -cf ../gnu.tar z && B "tar $R --transform=s,^z,ZZ, -cf ../ours.tar z")
  cmp -s gnu.tar ours.tar && ok 'transformed long name: bytes as GNU tar' || no 'transformed long name: bytes as GNU tar'
else
  echo "  (no GNU tar: byte comparison not run)"
fi
echo "r98-tar-xhdr-orig-name: $pass passed, $fail failed"
(( fail == 0 ))
