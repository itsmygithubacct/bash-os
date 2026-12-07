#!/bin/bash
# r87-a3-003: extracting a hard link whose target is not on disk must not
# delete an existing file. The file is replaced only when the link can be made.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r87-a3-003.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; tar "$@"' _ "$d" "$@"; }

if ! "$bash" --noprofile --norc -c 'enable tar 2>/dev/null; [[ $(type -t tar) == builtin && $(type -t pax) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no tar builtin'; exit 0
fi
cd "$d" || exit 1

mkdir -p src
echo data > src/h2
ln src/h2 src/h1
B -cf a.tar src/h2 src/h1 || { echo 'setup failed'; exit 1; }
list=$(B -tvf a.tar)
echo "$list" | grep -q 'src/h2$' && echo "$list" | grep -q 'link to src/h2' \
  && ok "archive stores h1 as a link to h2" || no "archive listing: [$list]"

mkdir -p k/src
echo keep > k/src/h1
B -xf a.tar -C k src/h1 >e 2>&1
rc=$?
[[ $rc == 2 && -f k/src/h1 && $(cat k/src/h1) == keep ]] && grep -q 'Cannot hard link' e \
  && ok "missing target leaves the existing file" || no "missing: rc=$rc body=[$(cat k/src/h1 2>&1)] err=[$(cat e)]"

rm -rf both
mkdir both
B -xf a.tar -C both >e 2>&1
rc=$?
[[ $rc == 0 && $(cat both/src/h2) == data && $(stat -c %i both/src/h1) == $(stat -c %i both/src/h2) ]] \
  && ok "both members extract as one inode" || no "both: rc=$rc err=[$(cat e)]"

rm -rf rep
mkdir -p rep/src
echo data > rep/src/h2
echo old > rep/src/h1
B -xf a.tar -C rep src/h1 >e 2>&1
rc=$?
[[ $rc == 0 && $(cat rep/src/h1) == data && $(stat -c %i rep/src/h1) == $(stat -c %i rep/src/h2) ]] \
  && ok "an existing file is replaced when the target is present" \
  || no "replace: rc=$rc body=[$(cat rep/src/h1 2>&1)] err=[$(cat e)]"

echo "r87-a3-003: $pass passed, $fail failed"
(( fail == 0 ))
