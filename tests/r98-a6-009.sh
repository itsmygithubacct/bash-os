#!/bin/bash
# r98-a6-009: tar's ustar and posix formats store a directory's name with a
# trailing '/', as GNU tar 1.35 does (and as the gnu format already did):
# "d/" in the ustar name field. A posix member's extended header is named
# like GNU's "%d/PaxHeaders/%f" ("./PaxHeaders/d", "d/PaxHeaders/a"); a
# posix name over 100 bytes goes in a path record with its first 100 bytes
# in the header. A ustar name splits into prefix and name at a '/' before
# the trailing one, and one that cannot split is "not dumped". pax -w
# itself still stores "d". tar -g names its posix dumpdir directories the
# same way as tar. With GNU tar on the host, the archives of a small tree
# must be the same bytes.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a6-009.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
mkdir -p t/d; echo 1 > t/d/a; touch -d @1700000000 t/d/a t/d
a60=$(printf 'a%.0s' {1..60}) b45=$(printf 'b%.0s' {1..45}) e120=$(printf 'e%.0s' {1..120})
mkdir -p "l/$a60/$b45" "u/$e120"; touch -d @1700000000 "l/$a60/$b45" "l/$a60" "u/$e120"
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1"; }
# FIELD of header block N (0-based) of ARCHIVE: name (0,100) or prefix (345,155).
field() {   # ARCHIVE BLOCK OFFSET LENGTH
  dd if="$1" bs=1 skip=$(( $2 * 512 + $3 )) count="$4" 2>/dev/null | tr -d '\0'
}
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
R=(--sort=name --mtime=@1700000000 --owner=0 --group=0 --numeric-owner)

(cd t && B "tar --format=ustar ${R[*]} -cf ../u.tar d")
check 'ustar directory name' 'd/' "$(field u.tar 0 0 100)"
check 'ustar file name' 'd/a' "$(field u.tar 1 0 100)"
(cd t && B "tar --format=posix ${R[*]} -cf ../p.tar d")
check 'posix directory extended header' './PaxHeaders/d' "$(field p.tar 0 0 100)"
check 'posix directory name' 'd/' "$(field p.tar 2 0 100)"
check 'posix file extended header' 'd/PaxHeaders/a' "$(field p.tar 3 0 100)"
(cd t && B "tar ${R[*]} -cf ../g.tar d")
check 'default (gnu) directory name' 'd/' "$(field g.tar 0 0 100)"
(cd t && B "BASHOS_PAX_AS=tar pax -w -x ustar -f ../x.tar d")
check 'pax -w as tar: directory name' 'd/' "$(field x.tar 0 0 100)"
(cd t && B "pax -w -x ustar -f ../y.tar d")
check 'pax -w: directory name unchanged' 'd' "$(field y.tar 0 0 100)"

(cd l && B "tar --format=ustar ${R[*]} -cf ../ul.tar $a60")
check 'ustar long directory: prefix' "$a60" "$(field ul.tar 1 345 155)"
check 'ustar long directory: name' "$b45/" "$(field ul.tar 1 0 100)"
(cd l && B "tar --format=posix ${R[*]} --pax-option=delete=atime,delete=ctime -cf ../pl.tar $a60")
check 'posix long directory: path record' "117 path=$a60/$b45/" "$(field pl.tar 2 0 512 | head -1)"
check 'posix long directory: header has the first 100 bytes' "$a60/${b45:0:39}" "$(field pl.tar 3 0 100)"
check 'posix long directory: no prefix' '' "$(field pl.tar 3 345 155)"
err=$(cd u && B "tar --format=ustar -cf ../uu.tar $e120" 2>&1); rc=$?
check 'ustar directory that cannot split' "tar: $e120/: file name is too long (cannot be split); not dumped|rc=2" \
  "$(printf '%s' "$err" | grep -v 'Exiting with failure' | tr '\n' '|')rc=$rc"

# tar -g: a posix dumpdir directory is named "d/" too; a long one has a path record.
(cd t && B "tar --format=posix ${R[*]} --pax-option=delete=atime,delete=ctime -g ../s1.snar -cf ../gd.tar d")
check 'posix -g directory name' 'd/' "$(field gd.tar 2 0 100)"
(cd l && B "tar --format=posix ${R[*]} --pax-option=delete=atime,delete=ctime -g ../s2.snar -cf ../gl.tar $a60")
check 'posix -g long directory: header has the first 100 bytes' "$a60/${b45:0:39}" "$(field gl.tar 5 0 100)"

G=$(command -v -p tar)
if [[ -n $G ]] && "$G" --version 2>/dev/null | grep -q 'GNU tar'; then
  for f in ustar posix gnu; do
    # posix records atime, which each tar's read of d/a moves: leave it out.
    P=(); [[ $f == posix ]] && P=(--pax-option=delete=atime)
    (cd t && "$G" --format=$f "${R[@]}" "${P[@]}" -cf ../h.tar d && B "tar --format=$f ${R[*]} ${P[*]} -cf ../b.tar d")
    cmp -s h.tar b.tar && ok "$f bytes as GNU tar" || no "$f bytes as GNU tar"
  done
  X="--format=posix ${R[*]} --pax-option=delete=atime,delete=ctime"
  (cd l && "$G" $X -g ../s3.snar -cf ../h.tar "$a60" && B "tar $X -g ../s4.snar -cf ../b.tar $a60")
  cmp -s h.tar b.tar && ok "posix -g bytes as GNU tar" || no "posix -g bytes as GNU tar"
else
  echo "  (no GNU tar: byte comparison not run)"
fi
echo "r98-a6-009: $pass passed, $fail failed"
(( fail == 0 ))
