#!/bin/bash
# r87-a3-002: tar --no-anchored matches a command-line member name after any '/'.
# The flag is per name: a name before it stays anchored, and --anchored
# restores that for the names that follow.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r87-a3-002.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; tar "$@"' _ "$d" "$@"; }

if ! "$bash" --noprofile --norc -c 'enable tar 2>/dev/null; [[ $(type -t tar) == builtin && $(type -t pax) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no tar builtin'; exit 0
fi
cd "$d" || exit 1

mkdir -p src/a other
echo one > src/a/one.txt
echo top > src/top.c
echo two > other/one.txt
B -cf a.tar src/top.c src/a/one.txt other/one.txt || { echo 'setup failed'; exit 1; }

run() {   # NAME WANT_RC WANT_SORTED_NAMES ARGS...
  local n=$1 want=$2 names=$3 rc o got
  shift 3
  o=$(B "$@" 2>e); rc=$?
  if [[ -z $o ]]; then got=
  else got=$(printf '%s\n' "$o" | LC_ALL=C sort | tr '\n' ' '); fi
  [[ $rc == "$want" && $got == "$names" ]] && ok "$n" || no "$n: rc=$rc want=$want got=[$got] err=[$(cat e)]"
}

run "exact name" 0 "src/a/one.txt " -tf a.tar src/a/one.txt
run "anchored one.txt misses" 2 "" -tf a.tar one.txt
run "no-anchored one.txt" 0 "other/one.txt src/a/one.txt " -tf a.tar --no-anchored one.txt
run "no-anchored a/one.txt" 0 "src/a/one.txt " -tf a.tar --no-anchored a/one.txt
run "wildcards without the flag miss" 2 "" -tf a.tar --wildcards 'one.*'
run "no-anchored wildcards" 0 "other/one.txt src/a/one.txt " -tf a.tar --wildcards --no-anchored 'one.*'
run "flag after the name does not apply" 2 "" -tf a.tar one.txt --no-anchored
run "later --anchored name stays whole" 0 "other/one.txt src/a/one.txt src/top.c " -tf a.tar --no-anchored one.txt --anchored src/top.c
run "suffix is a component, not a fragment" 2 "" -tf a.tar --no-anchored txt
run "directory prefix still selects under it" 0 "src/a/one.txt src/top.c " -tf a.tar --no-anchored src

mkdir x
B -xf a.tar -C x --no-anchored one.txt >e 2>&1
rc=$?
[[ $rc == 0 && -f x/src/a/one.txt && -f x/other/one.txt && ! -e x/src/top.c && $(cat x/src/a/one.txt) == one ]] \
  && ok "extract no-anchored one.txt" || no "extract: rc=$rc err=[$(cat e)]"
B --no-anchored=foo -tf a.tar >/dev/null 2>e
rc=$?
[[ $rc == 64 ]] && grep -q "doesn't allow an argument" e && ok "no-anchored takes no argument" \
  || no "argument: rc=$rc err=[$(cat e)]"

echo "r87-a3-002: $pass passed, $fail failed"
(( fail == 0 ))
