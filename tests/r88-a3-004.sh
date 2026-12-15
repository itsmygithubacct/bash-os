#!/bin/bash
# r88-a3-004: tar -t/-x apply --transform to a directory member without the
# trailing slash ustar stores, then put that slash back. An end-anchored
# expression renames the directory; a slash the expression adds is kept.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r88-a3-004.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; tar "$@"' _ "$d" "$@"; }

if ! "$bash" --noprofile --norc -c 'enable tar 2>/dev/null; [[ $(type -t tar) == builtin && $(type -t pax) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no tar builtin'; exit 0
fi
cd "$d" || exit 1

mkdir -p src/a src/e
printf one > src/a/one.txt
chmod 705 src/e
touch -d @1577934245 src/e
# GNU format, which is what the tar wrapper writes: a directory member keeps
# its trailing slash. The expression must not see that slash.
B --format=gnu -cf a.tar src || { echo 'setup failed'; exit 1; }

lines() { printf '%s\n' "$1" | LC_ALL=C sort | tr '\n' ' '; }

run_list() {   # NAME WANT_SORTED ARGS...
  local n=$1 want=$2 rc got
  shift 2
  got=$(B "$@" 2>e); rc=$?
  got=$(lines "$got")
  [[ $rc == 0 && $got == "$want" ]] && ok "$n" || no "$n: rc=$rc got=[$got] want=[$want] err=[$(cat e)]"
}

B --format=gnu -cf b.tar --transform 's,e$,EMPTY,' src >e 2>&1 || { echo "create failed: $(cat e)"; exit 1; }
run_list "create renames a directory" "src/ src/EMPTY/ src/a/ src/a/one.txt " -tf b.tar
B -cf u.tar src || { echo 'ustar setup failed'; exit 1; }
run_list "ustar directory name has no stored slash" "src/ src/EMPTY/ src/a/ src/a/one.txt " \
  -tf u.tar --transform 's,e$,EMPTY,' --show-transformed-names
run_list "list end-anchored directory" "src/ src/EMPTY/ src/a/ src/a/one.txt " \
  -tf a.tar --transform 's,e$,EMPTY,' --show-transformed-names
run_list "list drops a leading directory" "a/ e/ one.txt src/ " \
  -tf a.tar --transform 's,.*/,,' --show-transformed-names
run_list "trailing slash is not replaced" "src/ src_a/ src_a_one.txt src_e/ " \
  -tf a.tar --transform 's,/,_,g' --show-transformed-names
run_list "rule that wants the slash misses" "src/ src/a/ src/a/one.txt src/e/ " \
  -tf a.tar --transform 's,e/$,EMPTY,' --show-transformed-names
run_list "a slash from the expression is kept" "src// src/a// src/a/one.txt/ src/e// " \
  -tf a.tar --transform 's,$,/,' --show-transformed-names
run_list "named directory is selected as stored" "src/EMPTY/ " \
  -tf a.tar --transform 's,e$,EMPTY,' --show-transformed-names src/e
run_list "exclude sees the archived directory" "src/ src/a/ src/a/one.txt " \
  -tf a.tar --transform 's,e$,EMPTY,' --show-transformed-names --exclude=src/e

mkdir x
B -xpf a.tar -C x --transform 's,e$,EMPTY,' >e 2>&1
rc=$?
mt=$(stat -c %Y x/src/EMPTY 2>/dev/null || echo missing)
mode=$(stat -c %a x/src/EMPTY 2>/dev/null || echo missing)
[[ $rc == 0 && -d x/src/EMPTY && ! -e x/src/e && -f x/src/a/one.txt && $(cat x/src/a/one.txt) == one \
   && $mode == 705 && $mt == 1577934245 ]] \
  && ok "extract renames the directory and keeps its mode and time" \
  || no "extract end: rc=$rc mode=$mode mtime=$mt err=[$(cat e)]"

mkdir p
B -xf a.tar -C p --transform 's,^src/,,' >e 2>&1
rc=$?
[[ $rc == 0 && -d p/src && -d p/e && -d p/a && -f p/a/one.txt && ! -e p/src/e && ! -e p/src/a ]] \
  && ok "extract keeps the top directory the prefix rule misses" \
  || no "extract prefix: rc=$rc tree=[$(cd p && find . | LC_ALL=C sort | tr '\n' ' ')] err=[$(cat e)]"

mkdir s
B -xf a.tar -C s --transform 's,e$,EMPTY,' src/e >e 2>&1
rc=$?
[[ $rc == 0 && -d s/src/EMPTY && ! -e s/src/e && ! -e s/src/a ]] \
  && ok "extract of the stored directory name uses the new name" \
  || no "extract select: rc=$rc tree=[$(cd s && find . | LC_ALL=C sort | tr '\n' ' ')] err=[$(cat e)]"

mkdir f
B -xf a.tar -C f --transform 's,txt$,TXT,' >e 2>&1
rc=$?
[[ $rc == 0 && -f f/src/a/one.TXT && ! -e f/src/a/one.txt && $(cat f/src/a/one.TXT) == one ]] \
  && ok "a file name is still rewritten" \
  || no "file: rc=$rc err=[$(cat e)]"

echo "r88-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
