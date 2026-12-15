#!/bin/bash
# r93-a1-003: ls --quoting-style=locale and clocale (and QUOTING_STYLE)
# use the quotation marks U+2018 and U+2019 when the locale's character set
# is UTF-8, as GNU coreutils' quotearg does without a message catalog: an
# apostrophe then needs no escape, the closing mark does. Outside UTF-8,
# locale keeps 'like this' and clocale "like this".
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d /tmp/r93-a1-003.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t ls) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no ls builtin'; exit 0
fi
cd "$d" || exit 1
: > café; : > "it's"; : > "r’q"; : > "$(printf 't\tx')"
check() {   # LABEL WANT NAME ENV...
  local label=$1 want=$2 name=$3 got
  shift 3
  got=$(env -i "$@" "$bash" --noprofile --norc -c 'PATH=; ls -d "$@"' _ -- "$name" 2>&1)
  [[ $got == "$want" ]] && ok "$label" || no "$label: got [$got] want [$want]"
}
for s in locale clocale; do
  check "$s, C.UTF-8, café"  '‘café’'    café   LC_ALL=C.UTF-8 QUOTING_STYLE=$s
  check "$s, C.UTF-8, it's"  "‘it's’"    "it's" LC_ALL=C.UTF-8 QUOTING_STYLE=$s
  check "$s, C.UTF-8, r’q"   '‘r\’q’'    "r’q"  LC_ALL=C.UTF-8 QUOTING_STYLE=$s
  check "$s, C.UTF-8, tab"   '‘t\tx’'    "$(printf 't\tx')" LANG=C.UTF-8 QUOTING_STYLE=$s
done
check 'locale, C, café'    "'caf\\303\\251'" café   LC_ALL=C QUOTING_STYLE=locale
check "locale, C, it's"    "'it\\'s'"        "it's" LC_ALL=C QUOTING_STYLE=locale
check "clocale, C, it's"   "\"it's\""        "it's" LC_ALL=C QUOTING_STYLE=clocale
check 'LC_ALL=C overrides LANG' "'caf\\303\\251'" café LANG=C.UTF-8 LC_ALL=C QUOTING_STYLE=locale
got=$(env -i LC_ALL=C.UTF-8 "$bash" --noprofile --norc -c 'PATH=; ls --quoting-style=locale -d -- café')
[[ $got == '‘café’' ]] && ok '--quoting-style=locale' || no "--quoting-style=locale: got [$got]"
echo "r93-a1-003: $pass passed, $fail failed"
(( fail == 0 ))
