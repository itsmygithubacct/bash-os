#!/usr/bin/env bash
# tests/join-check.sh [BINARY] — join builtin against GNU join(1)
set -u
export LC_ALL=C
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
d=$(mktemp -d); trap 'rm -rf "$d"; kill $(jobs -p) 2>/dev/null' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
B(){ "$BX" -c 'PATH=; "$@"' _ "$@"; }

t=$(B type -t join 2>/dev/null) || t=
[[ $t == builtin ]] && ok "join is a builtin with empty PATH" || no "type -t join -> '$t'"

cd "$d"
printf '1 a\n2 b\n3 c\n' > left
printf '1 A\n2 B\n4 D\n' > right
: > empty

got=$(B join left right)
want=$'1 a A\n2 b B'
[[ $got == "$want" ]] && ok "inner join" || no "inner join '$got'"

got=$(B join -a 1 left right)
want=$'1 a A\n2 b B\n3 c'
[[ $got == "$want" ]] && ok "join -a1" || no "join -a1 '$got'"

if [[ -x /usr/bin/join ]]; then
  g=$(/usr/bin/join left right)
  b=$(B join left right)
  [[ $b == "$g" ]] && ok "matches GNU join" || no "builtin '$b' gnu '$g'"
  g=$(/usr/bin/join -a 1 left right)
  b=$(B join -a 1 left right)
  [[ $b == "$g" ]] && ok "matches GNU join -a1" || no "builtin -a1 '$b' gnu '$g'"
fi

B join left right >/dev/full 2>"$d/err"; rc=$?
[[ $rc != 0 ]] && grep -q 'write error' "$d/err" \
  && ok "write to /dev/full fails with a diagnostic" \
  || no "full rc=$rc err=$(cat "$d/err")"

if [[ -x /usr/bin/join ]]; then
  /usr/bin/join left right >/dev/full 2>"$d/gnu.err"; grc=$?
  [[ $grc != 0 ]] && grep -q 'write error' "$d/gnu.err" \
    && ok "GNU join also fails on /dev/full" \
    || no "GNU full rc=$grc err=$(cat "$d/gnu.err")"
fi

# Order checking follows GNU join: by default a disorder is reported once an
# unpairable line has been seen while both inputs remain, --check-order makes
# the first one fatal, and --nocheck-order turns the check off. Standard
# output, the diagnostics and the exit status must all match.
if [[ -x /usr/bin/join ]]; then
  printf 'b 1\na 2\nc 3\n' > u1; printf 'a x\nb y\nc z\n' > s1
  printf 'a 1\nb 2\nd 4\nc 3\ne 5\n' > late; printf 'a x\nb y\nc z\ne w\n' > s4
  printf 'c 9\nb 8\n' > u2; printf 'H1 h\nb 1\na 2\n' > hu; printf 'H2 g\na x\nb y\n' > hs
  printf 'a\n' > one; printf 'a\nc\nb\n' > tailu
  printf 'L:b\nM:a\n' > du; printf 'R:a\nS:b\n' > ds
  while IFS= read -r c; do
    g_out=$(PATH=/usr/bin:/bin bash -c "$c" 2>"$d/g.err"); g_rc=$?
    b_out=$("$BX" -c "PATH=; $c" 2>"$d/b.err"); b_rc=$?
    g_err=$(sed 's#^[^ ]*join: #join: #' "$d/g.err"); b_err=$(sed -E 's#^[^ ]*: line [0-9]+: ##' "$d/b.err")
    [[ $g_out == "$b_out" && $g_rc == "$b_rc" && $g_err == "$b_err" ]] && ok "order check matches GNU: $c" \
      || no "order check differs: $c: rc $g_rc/$b_rc out [$g_out]/[$b_out] err [$g_err]/[$b_err]"
  done <<'CASES'
join u1 s1
join --check-order u1 s1
join --nocheck-order u1 s1
join --check-order --nocheck-order u1 s1
join late s4
join --check-order late s4
join u1 u2
join -v1 u1 s1
join -a2 -e X -o 0,1.2,2.2 u1 s1
join --header hu hs
join - s1 < u1
join one tailu
join --check-order one tailu
join --check-order -t: -j2 du ds
join --check-order -a1 -a2 u1 u2
join -i u1 s1
CASES
fi

# -t takes one character of the locale's encoding: a multibyte separator in
# C.UTF-8 splits and joins like a byte one; in C it stays a two-byte string
# and is rejected as GNU join rejects it (r84-a1-006).
printf 'a\xc2\xb71\nb\xc2\xb72\nc\xc2\xb73\n' > mb1; printf 'a\xc2\xb7x\nb\xc2\xb7y\n' > mb2
got=$("$BX" -c 'PATH=; LC_ALL=C.UTF-8; join -t "$1" mb1 mb2' _ $'\xc2\xb7')
want=$'a\xc2\xb71\xc2\xb7x\nb\xc2\xb72\xc2\xb7y'
[[ $got == "$want" ]] && ok "join -t with a UTF-8 separator" || no "join -t UTF-8 '$got'"
got=$("$BX" -c 'PATH=; LC_ALL=C.UTF-8; join -t "$1" -a1 -e - -o 0,2.2,1.2 mb1 mb2' _ $'\xc2\xb7')
want=$'a\xc2\xb7x\xc2\xb71\nb\xc2\xb7y\xc2\xb72\nc\xc2\xb7-\xc2\xb73'
[[ $got == "$want" ]] && ok "join -t UTF-8 with -a1 -e -o" || no "join -t UTF-8 -o '$got'"
"$BX" -c 'PATH=; LC_ALL=C.UTF-8; join -t "$1" mb1 mb2' _ $'\xc2\xb7,' >/dev/null 2>"$d/mbt"; rc=$?
[[ $rc == 1 ]] && grep -q 'multi-character tab' "$d/mbt" \
  && ok "two characters still rejected in C.UTF-8" || no "C.UTF-8 two chars rc=$rc $(cat "$d/mbt")"
B join -t $'\xc2\xb7' mb1 mb2 >/dev/null 2>"$d/mbc"; rc=$?
[[ $rc == 1 ]] && grep -q 'multi-character tab' "$d/mbc" \
  && ok "multibyte -t rejected in the C locale" || no "C locale mb -t rc=$rc $(cat "$d/mbc")"

B join - - </dev/null >/dev/null 2>"$d/both"; rc=$?
[[ $rc != 0 ]] && grep -q 'standard input' "$d/both" \
  && ok "both files as stdin fail" || no "both-stdin rc=$rc err=$(cat "$d/both")"

B join left >/dev/null 2>"$d/miss"; rc=$?
[[ $rc != 0 && -s $d/miss ]] && ok "missing operand fails" || no "missing rc=$rc"

B join left right extra >/dev/null 2>"$d/extra"; rc=$?
[[ $rc != 0 && -s $d/extra ]] && ok "extra operand fails" || no "extra rc=$rc"

# A 64 KiB unmatched record fills stdio and fails the write. GNU then leaves
# without reading again; holding the producer open must not hang.
held(){
  local label=$1 extra=$2 matched=${3:-0}
  mkfifo "$d/h"
  {
    [[ $matched == 1 ]] && printf 'a '
    head -c 65536 /dev/zero | tr '\0' a
    printf '\n'
    [[ $matched == 1 ]] && printf 'b L\n'
    exec sleep 10
  } >"$d/h" &
  local wp=$!
  timeout 2 "$BX" -c "PATH=; join $extra >/dev/full" <"$d/h" 2>"$d/h.err"
  local rc=$?
  kill $wp 2>/dev/null; wait $wp 2>/dev/null || true
  rm -f "$d/h"
  if [[ $rc != 0 && $rc != 124 ]] && grep -q 'write error' "$d/h.err"; then
    ok "$label stops on write failure (rc=$rc)"
  else
    no "$label rc=$rc err=$(tr '\n' ' ' <"$d/h.err")"
  fi
}
held "unmatched -a1" "--nocheck-order -a1 - empty"
held "unmatched -a2" "--nocheck-order -a2 empty -"
held "header" "--header --nocheck-order - empty"
printf 'a R\nb S\n' > matchedright
held "matched Cartesian group" "--nocheck-order - matchedright" 1

# r98-a5-010: as GNU join, output written before a disorder diagnostic
# reaches stdout first, so in a combined log the message marks the spot.
printf 'a 1\nc 3\nb 2\nd 4\n' > o1; printf 'a x\nb y\nc z\nd w\n' > o2
LC_ALL=C B join o1 o2 >"$d/o.log" 2>&1; rc=$?
got=$(tr '\n' '|' <"$d/o.log")
want='a 1 x|join: o1:3: is not sorted: b 2|c 3 z|d 4 w|join: input is not in sorted order|'
[[ $rc == 1 && $got == "$want" ]] && ok "disorder diagnostic follows earlier output in a combined log" \
  || no "combined log rc=$rc '$got'"
LC_ALL=C B join - o2 <o1 >"$d/o.log" 2>&1; rc=$?
got=$(tr '\n' '|' <"$d/o.log")
[[ $rc == 1 && $got == "${want//o1:/-:}" ]] && ok "same ordering with standard input" \
  || no "stdin combined log rc=$rc '$got'"
printf 'b 1\na 2\n' > o3; printf 'a x\nb y\n' > o4
LC_ALL=C B join o3 o4 >"$d/o.log" 2>&1; rc=$?
got=$(tr '\n' '|' <"$d/o.log")
[[ $rc == 1 && $got == 'join: o3:2: is not sorted: a 2|b 1 y|join: input is not in sorted order|' ]] \
  && ok "final sorted-order message follows the last output line" \
  || no "final message rc=$rc '$got'"

python3 "$HERE/tests/sol-join-check.py" "$BX" \
  && ok "extended byte parity and repeated streams" || no "extended byte parity and repeated streams"

echo "join-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
