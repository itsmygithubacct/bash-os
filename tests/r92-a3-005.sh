#!/bin/bash
# r92-a3-005: tar --transform honours the case-conversion escapes of the
# replacement as GNU tar 1.35 does: \U and \L convert what follows until \E,
# \u and \l the first character of the next piece. Create, list and extract
# all use them; pax -s keeps its plain meaning (\U is a U).
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d /tmp/r92-a3-005.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; "$@"' _ "$d" "$@"; }

if ! "$bash" --noprofile --norc -c 'enable tar 2>/dev/null; [[ $(type -t tar) == builtin && $(type -t pax) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no tar builtin'; exit 0
fi
cd "$d" || exit 1
umask 022
mkdir -p s/dir
echo x > s/file.txt; echo y > s/dir/Mixed.TXT
B tar -cf a.tar -C s file.txt dir/Mixed.TXT || { echo 'setup failed'; exit 1; }

check() {   # NAME WANT EXPR  (a listing with --show-transformed-names)
  local got
  got=$(B tar -tf a.tar --show-transformed-names --transform="$3" 2>e | tr '\n' ' ')
  [[ $got == "$2" ]] && ok "$1" || no "$1: got=[$got] want=[$2] err=[$(cat e)]"
}
check '\U&'               'FILE.TXT DIR/MIXED.TXT ' 's,.*,\U&,'
check '\L& on the base'   'file.txt dir/mixed.txt ' 's,[^/]*$,\L&,'
check '\u&'               'File.txt dir/Mixed.TXT ' 's,^f,\u&,'
check '\U\1\E'            'FILE.txt dir/Mixed.TXT ' 's,\(.*\)\.txt,\U\1\E.txt,'
check '\L\u& (\u converts one character)' 'File.txt Dir/Mixed.TXT ' 's,.*,\L\u&,'
check '\u on a literal run then back to \U' 'QqQq.txt dir/Mixed.TXT ' 's,f,\U\uq\E\lQ,;s,ile,\U\uq\E\lQ,'
check '\l with a global flag' 'file.TXT dir/mixed.TXT ' 's,[[:upper:]],\l&,g;s,txt$,TXT,'
check 'plain replacement unchanged' 'FILE.txt dir/Mixed.TXT ' 's,file,FILE,'

got=$(B tar -cf b.tar --transform='s,.*,\U&,' -C s file.txt dir/Mixed.TXT 2>&1 && B tar -tf b.tar | tr '\n' ' ')
[[ $got == 'FILE.TXT DIR/MIXED.TXT ' ]] && ok 'create stores converted names' || no "create: got=[$got]"

mkdir r
B tar -xf a.tar -C r --transform='s,.*,\U&,' 2>e
got=$(cd r && find . -type f | sort | tr '\n' ' ')
[[ $got == './DIR/MIXED.TXT ./FILE.TXT ' ]] && ok 'extract creates converted names' || no "extract: got=[$got] err=[$(cat e)]"

got=$(B pax -f a.tar -s ',^f,\U&,' 2>&1 | tr '\n' ' ')
[[ $got == 'Ufile.txt dir/Mixed.TXT ' ]] && ok 'pax -s keeps \U as a plain U' || no "pax -s: got=[$got]"

echo "r92-a3-005: $pass passed, $fail failed"
(( fail == 0 ))
