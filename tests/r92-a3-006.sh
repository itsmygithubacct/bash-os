#!/bin/bash
# r92-a3-006: tar --show-omitted-dirs reports each directory member that
# -t, -x or -d passes over as "tar: NAME: Omitting" on stderr, as GNU tar
# 1.35 does: the stored name without its trailing slash, quoted as GNU
# quotes a name before a colon. Members that are selected are not reported,
# and without the option nothing is.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d /tmp/r92-a3-006.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; tar "$@"' _ "$d" "$@"; }

if ! "$bash" --noprofile --norc -c 'enable tar 2>/dev/null; [[ $(type -t tar) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no tar builtin'; exit 0
fi
cd "$d" || exit 1
umask 022
mkdir -p s/d/e s/x s/a:b
echo a > s/d/g; echo b > s/x/y
touch -d 2000-01-01 s/x/y s/x
B -cf a.tar -C s . || { echo 'setup failed'; exit 1; }

check() {   # NAME WANT-STDOUT WANT-STDERR ARGS...  (compared sorted)
  local n=$1 wo=$2 we=$3 rc out err
  shift 3
  wo=$(printf '%s' "$wo" | tr '|' '\n' | sort | tr '\n' '|')
  we=$(printf '%s' "$we" | tr '|' '\n' | sort | tr '\n' '|')
  # Sorted: the member order is the order the directory was read in.
  out=$(B "$@" 2>e | sort | tr '\n' '|'); rc=${PIPESTATUS[0]}
  err=$(grep -v 'Treating date' e | sort | tr '\n' '|')
  [[ $rc == 0 && $out == "$wo" && $err == "$we" ]] && ok "$n" \
    || no "$n: rc=$rc out=[$out] want=[$wo] err=[$err] want=[$we]"
}
all='tar: .: Omitting|tar: ./a\:b: Omitting|tar: ./x: Omitting|tar: ./d: Omitting|tar: ./d/e: Omitting|'
check 'list with a member operand' './d/g|' "$all" --show-omitted-dirs -tf a.tar ./d/g
check 'without the option nothing is reported' './d/g|' '' -tf a.tar ./d/g
check 'a selected directory is not reported' './d/|./d/e/|./d/g|' \
  'tar: .: Omitting|tar: ./a\:b: Omitting|tar: ./x: Omitting|' --show-omitted-dirs -tf a.tar ./d
check 'excluded directories are reported' './|./a:b/|./d/|./d/g|' \
  'tar: ./x: Omitting|tar: ./d/e: Omitting|' --show-omitted-dirs -tf a.tar --exclude=e --exclude=x
check '--quoting-style=shell quotes a name with a colon' './d/g|' \
  "tar: .: Omitting|tar: './a:b': Omitting|tar: ./x: Omitting|tar: ./d: Omitting|tar: ./d/e: Omitting|" \
  --show-omitted-dirs --quoting-style=shell -tf a.tar ./d/g
check 'directories older than --newer-mtime are reported' './|./a:b/|./d/|./d/e/|./d/g|' \
  'tar: ./x: Omitting|' --show-omitted-dirs -tf a.tar --newer-mtime=@946771200
check 'no operands: nothing is omitted' './|./a:b/|./x/|./x/y|./d/|./d/e/|./d/g|' '' --show-omitted-dirs -tf a.tar
mkdir r
check 'extract' '' "$all" --show-omitted-dirs -xf a.tar -C r ./d/g
[[ -f r/d/g && ! -e r/x ]] && ok 'extract still extracts only the operand' || no 'extract: wrong tree'
check 'diff' '' "$all" --show-omitted-dirs -df a.tar -C s ./d/g

echo "r92-a3-006: $pass passed, $fail failed"
(( fail == 0 ))
