#!/bin/bash
# r98-a4-004: in an s/// replacement \0 is the whole match, like & (GNU
# sed, with or without --posix). The sed builtin took \0 as \0 only under
# --posix and otherwise wrote a literal 0, so s/.*/"\0"/ printed "0".
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
if ! "$bash" --noprofile --norc -c '[[ $(type -t sed) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no sed builtin'; exit 0
fi
S() { "$bash" --noprofile --norc -c 'PATH=; sed "$@"' sed "$@"; }
chk() {   # INPUT WANT SED-ARGS...
  local in=$1 want=$2 got; shift 2
  got=$(printf '%s\n' "$in" | S "$@" 2>&1)
  if [[ $got == "$want" ]]; then echo "  PASS  sed $*"; pass=$((pass + 1))
  else echo "  FAIL  sed $*: want '$want' got '$got'"; fail=$((fail + 1)); fi
}
chk abc     'a[b]c'       's/b/[\0]/'
chk abc     'cba-abc'     -E 's/(a)(b)(c)/\3\2\1-\0/'
chk key=val '"key=val"'   's/.*/"\0"/'
chk x1y22   'x<1>y<22>'   's/[0-9]\+/<\0>/g'
chk abc     'a<b><c>'     's/[a-c]/<\0>/2g'
chk abc     'aabc'        's/\(a\)b/\1\0/'
chk abc     '[]a[]b[]c[]' 's/x*/[\0]/g'
chk abc     'aBXc'        's/b/\U\0x/'
chk abc     'a[b]c'       --posix 's/b/[\0]/'
chk abc     'a[b]c'       's/b/[&]/'
# Not a reference: an escaped backslash, a digit after \0, numeric escapes,
# and \0 when 0 is the delimiter.
chk abc     'a\0c'        's/b/\\0/'
chk abc     'ab0c'        's/b/\00/'
chk abc     'a000c'       's/b/\o060\x30\d048/'
chk abc     'a[0]c'       's0b0[\0]0'
got=$(printf 'a\0b\0' | S -z 's/./(\0)/' | tr '\0' ' ')
[[ $got == '(a) (b) ' ]] && { echo '  PASS  sed -z'; pass=$((pass + 1)); } \
  || { echo "  FAIL  sed -z: '$got'"; fail=$((fail + 1)); }
echo "r98-a4-004: $pass passed, $fail failed"
(( fail == 0 ))
