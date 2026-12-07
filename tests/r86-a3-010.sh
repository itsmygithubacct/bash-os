#!/bin/bash
# r86-a3-010: tail accepts --max-unchanged-stats=N and, with --follow=name,
# reopens a file that stays the same size for N sleep intervals.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r86-a3-010.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" || exit 1; shift; tail "$@"' _ "$d" "$@"; }

if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t tail) == builtin ]]'; then
  echo 'SKIP: no tail builtin'; exit 0
fi
cd "$d" || exit 1

seq 2 > l
o=$(timeout 1 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -F --max-unchanged-stats=2 -s 0.2 l' _ "$d" 2> e)
s=$?
[[ $s == 124 && $o == $'1\n2' && ! -s e ]] && ok "-F --max-unchanged-stats=2 follows until timeout" \
  || no "accept: s=$s out=[$o] err=[$(cat e)]"

o=$(timeout 1 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -F --max-unchanged-stats 2 -s 0.2 l' _ "$d" 2> e)
s=$?
[[ $s == 124 && $o == $'1\n2' ]] && ok "separate --max-unchanged-stats 2 is accepted" \
  || no "separate: s=$s out=[$o] err=[$(cat e)]"

o=$(B --max-unchanged-stats=2 l 2> e)
s=$?
[[ $s == 0 && $o == $'1\n2' && ! -s e ]] && ok "without -f the option is accepted and the tail is printed" \
  || no "nofollow: s=$s out=[$o] err=[$(cat e)]"

B --max-unchanged-stats=0 l >/dev/null 2> e
[[ $? == 0 && ! -s e ]] && ok "--max-unchanged-stats=0 is a valid count" \
  || no "zero: rc=$? err=[$(cat e)]"

B --max-unchanged-stats=x l >/dev/null 2> e
s=$?
[[ $s == 1 && $(cat e) == "tail: invalid maximum number of unchanged stats between opens: 'x'" ]] \
  && ok "a non-numeric value is rejected" || no "bad: s=$s err=[$(cat e)]"

B --max-unchanged-stats >/dev/null 2> e
s=$?
[[ $s == 1 && $(cat e) == $'tail: option \'--max-unchanged-stats\' requires an argument\nTry \'tail --help\' for more information.' ]] \
  && ok "a missing value is rejected" || no "missing: s=$s err=[$(cat e)]"

printf '1\n' > rot
timeout 2.5 "$bash" --noprofile --norc -c 'PATH=/usr/bin:/bin; cd "$1" && tail -F --max-unchanged-stats=1 -s 0.2 rot' _ "$d" > or 2> er &
sleep 0.4
mv rot rot.old
sleep 0.3
printf '3\n' > rot
sleep 1.6
wait || true
grep -q '^1$' or && grep -q '^3$' or && ok "follow-by-name with N=1 reads the replacement file" \
  || no "rotate out=[$(cat or)] err=[$(cat er)]"

echo "r86-a3-010: $pass passed, $fail failed"
(( fail == 0 ))
