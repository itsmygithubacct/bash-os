#!/usr/bin/env bash
# tests/lsof-fd-set.sh [BINARY]
# r89-a3-003. lsof -d takes FD numbers, LO-HI ranges and lsof's FD names,
# each optionally behind ^. An unknown name, a range without digits, a
# negative number or an empty set is a usage error (status 1), as in lsof
# 4.99; they used to select nothing, or every descriptor for an empty set,
# with status 0. Only this run's own child is examined.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'lsof-fd-set: missing %s\n' "$BX" >&2; exit 1; }
kind=$("$BX" --norc -c 'PATH=; type -t lsof' 2>/dev/null)
[[ $kind == builtin ]] || { echo "lsof-fd-set: SKIP (lsof is not a builtin)"; exit 0; }
[[ -r /proc/self/stat ]] || { echo "lsof-fd-set: SKIP (no /proc)"; exit 0; }

got=$(cd / && env -i PATH= LC_ALL=C "$BX" --norc -c '
sleep 30 < /dev/null & a=$!
read -r -t 0.3 <> <(:) || :
t(){
  local out rc
  out=$(lsof -w -a -p $a -d "$1" 2>&1); rc=$?
  printf "[%s] rc=%s %s %s\n" "$1" $rc "$(head -1 <<<"$out")" "$(grep -c . <<<"$out")"
}
for d in abc x-y "" - -1 ^-1 2-1 1-1 1-x 1x TXT cwd,abc ^abc; do t "$d"; done
for d in 0 txt cwd,0 0-2 ^txt , ^; do
  out=$(lsof -w -a -p $a -d "$d" 2>&1); rc=$?
  printf "[%s] rc=%s rows=%s\n" "$d" $rc $(( $(grep -c . <<<"$out") > 1 ))
done
kill $a; wait
' 2>&1)
want="[abc] rc=1 lsof: invalid fd type given in -d option 2
[x-y] rc=1 lsof: non-digit in -d FD range: x-y 2
[] rc=1 lsof: no file descriptor specified 2
[-] rc=1 lsof: illegal FD range for -d: - 2
[-1] rc=1 lsof: illegal FD range for -d: -1 2
[^-1] rc=1 lsof: illegal FD range for -d: -1 2
[2-1] rc=1 lsof: -d FD range's low >= its high: 2-1 2
[1-1] rc=1 lsof: -d FD range's low >= its high: 1-1 2
[1-x] rc=1 lsof: non-digit in -d FD range: 1-x 2
[1x] rc=1 lsof: invalid fd type given in -d option 2
[TXT] rc=1 lsof: invalid fd type given in -d option 2
[cwd,abc] rc=1 lsof: invalid fd type given in -d option 2
[^abc] rc=1 lsof: invalid fd type given in -d option 2
[0] rc=0 rows=1
[txt] rc=0 rows=1
[cwd,0] rc=0 rows=1
[0-2] rc=0 rows=1
[^txt] rc=0 rows=1
[,] rc=0 rows=1
[^] rc=0 rows=1"
if [[ $got == "$want" ]]; then
  echo "lsof-fd-set: 1 passed, 0 failed"
else
  printf 'FAIL lsof -d sets\nwant: %q\ngot:  %q\n' "$want" "$got"
  echo "lsof-fd-set: 0 passed, 1 failed"
  exit 1
fi
