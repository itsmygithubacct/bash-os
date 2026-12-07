#!/bin/bash
# r89-a3-001: tar -t --show-transformed-names lists each member as -x with
# --strip-components would name it, as GNU tar does: the leading components
# are removed (after --transform), a directory left with no name lists as
# "/", a hard-link target is stripped and a symbolic-link target is not.
# Without --show-transformed-names the stored names are listed. GNU format
# keeps the trailing slash of a directory, as the image wrapper writes it.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d /tmp/r89-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; tar "$@"' _ "$d" "$@"; }

if ! "$bash" --noprofile --norc -c 'enable tar 2>/dev/null; [[ $(type -t tar) == builtin && $(type -t pax) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no tar builtin'; exit 0
fi
cd "$d" || exit 1

umask 022
mkdir -p src/sub
echo 1 > src/a; echo 2 > src/sub/b; echo 3 > top
ln -s src/a src/lnk
ln src/a src/hl
B --format=gnu -cf a.tar src/a src/hl src/lnk src/sub top || { echo 'setup failed'; exit 1; }

check() {   # NAME WANT ARGS...
  local n=$1 want=$2 rc got
  shift 2
  # Mark each line: a member stripped to nothing lists as an empty line.
  got=$(B "$@" 2>e | sed 's/$/|/' | tr -d '\n'; exit "${PIPESTATUS[0]}"); rc=$?
  [[ $rc == 0 && $got == "$want" ]] && ok "$n" || no "$n: rc=$rc got=[$got] want=[$want] err=[$(cat e)]"
}

check "strip 1 lists the stripped names" "a|hl|lnk|sub/|sub/b||" \
  -tf a.tar --strip-components=1 --show-transformed-names
check "without the option the stored names are listed" "src/a|src/hl|src/lnk|src/sub/|src/sub/b|top|" \
  -tf a.tar --strip-components=1
check "a directory with no name left lists as /" "|||/|b||" \
  -tf a.tar --strip-components=2 --show-transformed-names
check "strip 0 changes nothing" "src/a|src/hl|src/lnk|src/sub/|src/sub/b|top|" \
  -tf a.tar --strip-components=0 --show-transformed-names
check "strip applies after --transform" "|||/|b||" \
  -tf a.tar --strip-components=1 --show-transformed-names --transform='s,^src/,,'
check "member operands still name the stored member" "b|" \
  -tf a.tar --strip-components=2 --show-transformed-names src/sub/b

got=$(B -tvf a.tar --strip-components=1 --show-transformed-names 2>e | awk '{ $1 = $2 = $3 = $4 = $5 = ""; sub(/^ +/, ""); print }' | sed 's/$/|/' | tr -d '\n')
[[ $got == "a|hl link to a|lnk -> src/a|sub/|sub/b||" ]] \
  && ok "-tv strips a hard-link target, not a symlink target" \
  || no "-tv: got=[$got] err=[$(cat e)]"

echo "r89-a3-001: $pass passed, $fail failed"
(( fail == 0 ))
