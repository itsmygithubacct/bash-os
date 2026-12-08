#!/bin/bash
# Without -P, tar stores an absolute hard link target without its leading
# '/' and says so once, after the member-name line, as GNU tar 1.35 does:
#   tar: Removing leading `/' from member names
#   tar: Removing leading `/' from hard link targets
# Both the tar builtin and pax -w as tar (bashy-box's tar.sh) report it.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-hlwarn.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
mkdir z; echo 1 > z/f; ln z/f z/g; ln z/f z/h
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1" 2>&1; echo "rc=$?"; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
want=$'tar: Removing leading `/\' from member names\ntar: Removing leading `/\' from hard link targets\nrc=0'
check 'tar: absolute hard links' "$want" "$(B "tar -cf a.tar $d/z")"
check 'tar -P: no warning' 'rc=0' "$(B "tar -P -cf b.tar $d/z")"
check 'tar: relative names: no warning' 'rc=0' "$(B 'tar -cf c.tar z')"
check 'pax -w as tar: hard link line' $'tar: Removing leading `/\' from hard link targets\nrc=0' \
  "$(B "BASHOS_PAX_AS=tar pax -w -o strip-slash -f d.tar $d/z")"
check 'plain pax -w: no warning' 'rc=0' "$(B "pax -w -o strip-slash -f e.tar $d/z")"
echo "r98-tar-hardlink-slash-warning: $pass passed, $fail failed"
(( fail == 0 ))
