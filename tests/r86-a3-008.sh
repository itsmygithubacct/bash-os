#!/bin/bash
# r86-a3-008: tail -q -f prints no ==> FILE <== headers for followed data.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r86-a3-008.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
T() { timeout "$1" "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; tail "$@"' _ "$d" "${@:2}"; }

if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t tail) == builtin ]]'; then
  echo 'SKIP: no tail builtin'; exit 0
fi
cd "$d" || exit 1

printf 'a\n' > x1
printf 'b\n' > x2
got=$("$bash" --noprofile --norc -c 'PATH=; cd "$1" && tail -q x1 x2' _ "$d"; printf x)
[[ $got == $'a\nb\nx' ]] && ok "tail -q initial output has no headers" || no "initial quiet [$got]"

T 2 -q -f -s 0.2 x1 x2 > o 2> e &
sleep 0.5
printf 'a2\n' >> x1
sleep 0.5
printf 'b2\n' >> x2
sleep 1.2
wait || true
flat=$(tr '\n' ' ' < o)
[[ $flat == 'a b a2 b2 ' && $(grep -c '==>' o) == 0 && $(grep -c '==>' e) == 0 ]] \
  && ok "-q -f appends a2 and b2 with no headers" \
  || no "-q -f out=[$flat] err=[$(cat e)]"

printf 'a\n' > y1
printf 'b\n' > y2
T 2 -f -s 0.2 y1 y2 > o2 2> e2 &
sleep 0.5
printf 'a2\n' >> y1
sleep 0.5
printf 'b2\n' >> y2
sleep 1.2
wait || true
grep -q '==> y1 <==' o2 && grep -q '==> y2 <==' o2 && grep -q '^a2$' o2 && grep -q '^b2$' o2 \
  && ok "without -q, follow still prints headers on a file switch" \
  || no "headers missing out=[$(cat o2)] err=[$(cat e2)]"

T 2 --quiet -f -s 0.2 y1 y2 > oq 2> eq &
sleep 0.4
printf 'a3\n' >> y1
sleep 0.8
wait || true
grep -q '==>' oq && no "--quiet still printed a header" || ok "--quiet suppresses follow headers"
grep -q '^a3$' oq && ok "--quiet still prints the appended line" || no "--quiet missed a3 [$(cat oq)]"

echo "r86-a3-008: $pass passed, $fail failed"
(( fail == 0 ))
