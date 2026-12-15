#!/bin/bash
# r86-a3-009: tail -f follows a regular file on standard input, and on "-".
# A pipe on stdin still ignores -f. -F still cannot follow stdin by name.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r86-a3-009.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }

if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t tail) == builtin ]]'; then
  echo 'SKIP: no tail builtin'; exit 0
fi
cd "$d" || exit 1

seq 3 > l
timeout 1.5 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -f -s 0.2 l' _ "$d" > o1 2> e1 &
sleep 0.5
printf '4\n' >> l
sleep 1.2
wait || true
[[ $(tr '\n' ' ' < o1) == '1 2 3 4 ' ]] && ok "named file follow still appends" \
  || no "named follow [$(cat o1)] err=[$(cat e1)]"

seq 3 > l
timeout 1.5 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -f -s 0.2 < l' _ "$d" > o2 2> e2 &
sleep 0.5
printf '4\n' >> l
sleep 1.2
wait || true
[[ $(tr '\n' ' ' < o2) == '1 2 3 4 ' ]] && ok "tail -f < file follows the append" \
  || no "stdin redirect [$(cat o2)] err=[$(cat e2)]"

seq 3 > l
timeout 1.5 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -f -s 0.2 - < l' _ "$d" > o3 2> e3 &
sleep 0.5
printf '4\n' >> l
sleep 1.2
wait || true
[[ $(tr '\n' ' ' < o3) == '1 2 3 4 ' ]] && ok "tail -f - follows the append" \
  || no "dash [$(cat o3)] err=[$(cat e3)]"

got=$(printf 'x\ny\n' | timeout 3 "$bash" --noprofile --norc -c 'PATH=; tail -f; echo "rc=$?"')
[[ $got == $'x\ny\nrc=0' ]] && ok "tail -f on a pipe prints and exits" \
  || no "pipe [$got]"

got=$(printf 'x\ny\n' | timeout 3 "$bash" --noprofile --norc -c 'PATH=; tail -f -; echo "rc=$?"')
[[ $got == $'x\ny\nrc=0' ]] && ok "tail -f - on a pipe prints and exits" \
  || no "dash pipe [$got]"

got=$(printf 'x\n' | timeout 3 "$bash" --noprofile --norc -c 'PATH=; tail -F; echo "rc=$?"' 2>&1)
[[ $got == $'tail: cannot follow \'-\' by name\nrc=1' ]] && ok "tail -F on stdin is still refused" \
  || no "tail -F stdin [$got]"

printf 'old\n' > n0
timeout 1.5 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -n 0 -f -s 0.2 < n0' _ "$d" > on 2> en &
sleep 0.4
printf 'new\n' >> n0
sleep 1.1
wait || true
[[ $(cat on) == $'new' ]] && ok "tail -n 0 -f < file shows only the append" \
  || no "-n 0 stdin [$(cat on)] err=[$(cat en)]"

printf 'abcde\n' > lt
timeout 1.5 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -f -s 0.2 < lt' _ "$d" > ot 2> et &
sleep 0.4
printf 'Z\n' > lt
sleep 1.1
wait || true
[[ $(cat ot) == $'abcde\nZ' && $(cat et) == "tail: 'standard input': file truncated" ]] \
  && ok "truncation of a stdin regular file is reported and followed" \
  || no "truncate out=[$(cat ot)] err=[$(cat et)]"

echo "r86-a3-009: $pass passed, $fail failed"
(( fail == 0 ))
