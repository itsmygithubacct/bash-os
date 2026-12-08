#!/bin/bash
# r97-a1-003: ps takes every header spelling procps-ng 4.0.4 does: --header,
# --headers, --heading, --headings repeat the header; --no-header(s),
# --no-heading(s) and the --noheader... forms drop it.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if [[ $("$bash" --noprofile --norc -c 'type -t ps' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no ps builtin'; exit 0
fi
P() { "$bash" --noprofile --norc -c 'ps -p $$ -o pid "$1"; echo "rc=$?"' ps "$1" 2>&1; }
for o in --no-header --no-headers --no-heading --no-headings \
         --noheader --noheaders --noheading --noheadings; do
  out=$(P "$o"); mapfile -t L <<<"$out"
  [[ ${#L[@]} == 2 && ${L[0]} =~ ^\ *[0-9]+$ && ${L[1]} == rc=0 ]] \
    && ok "$o: no header" || no "$o: got [$out]"
done
for o in --header --headers --heading --headings; do
  out=$(P "$o"); mapfile -t L <<<"$out"
  [[ ${#L[@]} == 3 && ${L[0]} =~ ^\ *PID$ && ${L[1]} =~ ^\ *[0-9]+$ && ${L[2]} == rc=0 ]] \
    && ok "$o: header" || no "$o: got [$out]"
done
out=$(P --no-headerz)
[[ $out == *'unknown gnu long option'* && $out == *rc=1 ]] && ok 'other spellings stay unknown' \
  || no "--no-headerz: got [$out]"
echo "r97-a1-003: $pass passed, $fail failed"
(( fail == 0 ))
