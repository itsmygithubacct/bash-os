#!/bin/bash
# r93-a1-004: stat %N in a user format quotes the name as GNU coreutils
# does, by default in the shell-escape-always style that ls uses: a tab, an
# invalid byte or an escape character goes into a $'...' segment instead of
# reaching the terminal raw. QUOTING_STYLE picks another ls style, and the
# default layout still shows the bare name.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d /tmp/r93-a1-004.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t stat) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no stat builtin'; exit 0
fi
cd "$d" || exit 1
tab=$(printf 'tab\tx') bad=$(printf 'bad\377x') esc=$(printf 'esc\033[1mx')
: > "$tab"; : > "$bad"; : > "$esc"; : > 'sp ace'; : > "it's"; : > café; ln -s "$tab" lnk
check() {   # LABEL WANT ENV... -- STAT-ARGS...
  local label=$1 want=$2 got e=()
  shift 2
  while [[ $1 != -- ]]; do e+=("$1"); shift; done
  shift
  got=$(env -i "${e[@]}" "$bash" --noprofile --norc -c 'PATH=; stat "$@"' _ "$@" 2>&1)
  [[ $got == "$want" ]] && ok "$label" || no "$label: got [$got] want [$want]"
}
for loc in C.UTF-8 C; do
  check "$loc tab"     "'tab'\$'\\t''x'"        LC_ALL=$loc -- -c %N "$tab"
  check "$loc \\377"   "'bad'\$'\\377''x'"      LC_ALL=$loc -- -c %N "$bad"
  check "$loc escape"  "'esc'\$'\\033''[1mx'"   LC_ALL=$loc -- -c %N "$esc"
  check "$loc space"   "'sp ace'"               LC_ALL=$loc -- -c %N 'sp ace'
  check "$loc it's"    "\"it's\""               LC_ALL=$loc -- -c %N "it's"
  check "$loc link"    "'lnk' -> 'tab'\$'\\t''x'" LC_ALL=$loc -- -c %N lnk
  check "$loc --printf" "'tab'\$'\\t''x'"       LC_ALL=$loc -- --printf=%N "$tab"
done
check 'C café'                "'caf'\$'\\303\\251'" LC_ALL=C -- -c %N café
check 'C.UTF-8 café'          "'café'"              LC_ALL=C.UTF-8 -- -c %N café
check 'QUOTING_STYLE=shell-escape' "'tab'\$'\\t''x'" LC_ALL=C QUOTING_STYLE=shell-escape -- -c %N "$tab"
check 'QUOTING_STYLE=shell-escape plain' 'café'     LC_ALL=C.UTF-8 QUOTING_STYLE=shell-escape -- -c %N café
check 'QUOTING_STYLE=c'       '"tab\tx"'            LC_ALL=C QUOTING_STYLE=c -- -c %N "$tab"
check 'QUOTING_STYLE=escape'  'tab\tx'              LC_ALL=C QUOTING_STYLE=escape -- -c %N "$tab"
check 'QUOTING_STYLE=literal' "$tab"                LC_ALL=C QUOTING_STYLE=literal -- -c %N "$tab"
check 'QUOTING_STYLE=locale, UTF-8' '‘tab\tx’'      LC_ALL=C.UTF-8 QUOTING_STYLE=locale -- -c %N "$tab"
got=$(env -i LC_ALL=C "$bash" --noprofile --norc -c 'PATH=; stat "$@"' _ "$tab" | head -1)
[[ $got == "  File: $tab" ]] && ok 'default layout shows the bare name' || no "default layout: got [$got]"
echo "r93-a1-004: $pass passed, $fail failed"
(( fail == 0 ))
