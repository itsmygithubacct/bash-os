#!/bin/bash
# r99-a6-018: tar --quoting-style=locale and clocale quote as GNU tar 1.35
# does without a message catalog: in the C locale locale writes 'NAME'
# (a quote inside gets a backslash) and clocale "NAME"; in a UTF-8 locale
# both write U+2018 NAME U+2019. The escapes are c's; c keeps "NAME".
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a6-018.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar' >/dev/null 2>&1; then
  echo 'SKIP: no tar builtin'; exit 0
fi
cd "$d" || exit 1
umask 022
touch 'a b' "q'x" 'd"q' $'n\nl' 'b\s'
# The listing of a.tar with --quoting-style=$2 in locale $1, '|'-joined.
Q() { LC_ALL=$1 timeout -k 2 20 "$bash" --noprofile --norc -c 'enable tar; tar -tf a.tar --quoting-style="$1"' tar "$2" 2>&1 | tr '\n' '|'; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
LC_ALL=C "$bash" --noprofile --norc -c 'enable tar; tar -cf a.tar "$@"' tar 'a b' "q'x" 'd"q' $'n\nl' 'b\s'

check 'locale in C' "'a b'|'q\\'x'|'d\"q'|'n\\nl'|'b\\\\s'|" "$(Q C locale)"
check 'clocale in C' "\"a b\"|\"q'x\"|\"d\\\"q\"|\"n\\nl\"|\"b\\\\s\"|" "$(Q C clocale)"
check 'c in C' "\"a b\"|\"q'x\"|\"d\\\"q\"|\"n\\nl\"|\"b\\\\s\"|" "$(Q C c)"
# A UTF-8 locale, when this system has one.
if [[ $(LC_ALL=C.UTF-8 "$bash" --noprofile --norc -c 'x=é; echo ${#x}' 2>/dev/null) == 1 ]]; then
  check 'locale in UTF-8' "‘a b’|‘q'x’|‘d\"q’|‘n\\nl’|‘b\\\\s’|" "$(Q C.UTF-8 locale)"
  check 'clocale in UTF-8' "‘a b’|‘q'x’|‘d\"q’|‘n\\nl’|‘b\\\\s’|" "$(Q C.UTF-8 clocale)"
  check 'c in UTF-8' "\"a b\"|\"q'x\"|\"d\\\"q\"|\"n\\nl\"|\"b\\\\s\"|" "$(Q C.UTF-8 c)"
else
  echo '  SKIP  no C.UTF-8 locale'
fi
echo "r99-a6-018: $pass passed, $fail failed"
(( fail == 0 ))
