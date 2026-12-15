#!/usr/bin/env bash
# tests/tail-check.sh [BINARY] — tail builtin: repeated stdin, errors, GNU last-line
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash-tail}")
[[ -x $BX ]] || { echo "tail-check: missing binary $BX"; exit 1; }
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
printf 'alpha\nbeta\n' > "$d/input"

# Command substitution strips trailing newlines; append a sentinel inside
# the same substitution so they survive.
# Three fresh redirections of the same file. Empty PATH.
got=$("$BX" -c 'PATH=; tail -n 1 < "$1"; tail -n 1 < "$1"; tail -n 1 < "$1"' _ "$d/input"; printf x)
if [[ $got == $'beta\nbeta\nbeta\nx' ]]; then
  ok "three fresh tail -n 1 redirections print beta three times"
else
  no "repeat-input got $(printf %s "$got" | od -An -tx1 | tr -s ' ') want beta x3"
fi

# Named file is unaffected (control).
got=$("$BX" -c 'PATH=; tail -n 1 "$1"' _ "$d/input"; printf x)
if [[ $got == $'beta\nx' ]]; then
  ok "tail -n 1 named file"
else
  no "named file $(printf %s "$got" | od -An -tx1 | tr -s ' ')"
fi

got=$("$BX" -c 'PATH=; printf "a\nb\nc\n" | tail -n 1'; printf x)
if [[ $got == $'c\nx' ]]; then
  ok "tail -n 1 on a pipe"
else
  no "pipe $(printf %s "$got" | od -An -tx1 | tr -s ' ')"
fi

# Partial-read then tail, matching GNU.
if command -v /usr/bin/tail >/dev/null; then
  printf 'one\ntwo\nthree\nfour\n' > "$d/four"
  gnu=$( { read -r x; /usr/bin/tail -n 100000; } < "$d/four" )
  bos=$("$BX" -c 'PATH=; { read -r x; tail -n 100000; }' < "$d/four")
  if [[ $bos == "$gnu" ]]; then
    ok "tail after a partial shell read matches GNU"
  else
    no "partial-read bos=$(printf %s "$bos" | od -An -tx1) gnu=$(printf %s "$gnu" | od -An -tx1)"
  fi
fi

# Output failure must not hang reading forever. /dev/zero never ends;
# /dev/full fails the first write. Bound the wait so a hang is a FAIL.
if [[ -e /dev/zero && -e /dev/full ]]; then
  /usr/bin/timeout 2 "$BX" -c 'PATH=; tail -c +1' < /dev/zero > /dev/full 2>"$d/err"
  rc=$?
  if [[ $rc == 124 ]]; then
    no "write-error hung until timeout (still reading after stdout failed)"
  elif [[ $rc != 0 ]]; then
    ok "write-error stops (rc=$rc)"
  else
    no "write-error returned 0"
  fi
fi

# A huge line count must not crash on a failed ring allocation.
/usr/bin/timeout 2 "$BX" -c 'PATH=; tail -n 1073741824' < "$d/input" >"$d/huge-out" 2>"$d/huge-err"
rc=$?
if [[ $rc == 124 ]]; then
  no "huge -n hung or never returned"
elif [[ $rc -ge 128 ]]; then
  no "huge -n died with signal $((rc-128))"
else
  ok "huge -n did not crash (rc=$rc)"
fi

# r81-a3-013: -f with no FILE and a pipe on stdin prints the tail and
# exits at end of input (POSIX ignores -f there); -F cannot follow stdin.
got=$(printf 'x\ny\n' | /usr/bin/timeout 5 "$BX" -c 'PATH=; tail -f; echo "rc=$?"' 2>&1)
if [[ $got == $'x\ny\nrc=0' ]]; then
  ok "tail -f on a stdin pipe prints the tail and exits"
else
  no "tail -f stdin pipe got [$got]"
fi
got=$(printf 'x\ny\n' | /usr/bin/timeout 5 "$BX" -c 'PATH=; tail -n1 -f; echo "rc=$?"' 2>&1)
if [[ $got == $'y\nrc=0' ]]; then
  ok "tail -n1 -f on a stdin pipe"
else
  no "tail -n1 -f stdin pipe got [$got]"
fi
got=$(printf 'x\ny\n' | /usr/bin/timeout 5 "$BX" -c 'PATH=; tail -F; echo "rc=$?"; tail --follow=name -; echo "rc=$?"' 2>&1)
if [[ $got == $'tail: cannot follow \'-\' by name\nrc=1\ntail: cannot follow \'-\' by name\nrc=1' ]]; then
  ok "tail -F on stdin is refused before any output"
else
  no "tail -F stdin got [$got]"
fi

# r92-a3-002: counts of 2^31 and more are valid for -c/-n in both forms;
# values too large to represent saturate ("everything" / "nothing").
printf '0123456789\n' > "$d/s"
got=$("$BX" -c 'PATH=; cd "$1" || exit
  for a in "-c +2147483648" "-n +4294967296" "-c 2147483648" "-n 4294967297" \
           "-c +99999999999999999999999" "-n 99999999999999999999999" "-n 3E" "-c +1T"; do
    printf "[%s]" "$(tail $a s 2>&1)$?"
  done
  printf "[%s]" "$(cat s | tail -c 2147483648)" "$(cat s | tail -n 4294967297)"' _ "$d")
if [[ $got == '[0][0][01234567890][01234567890][0][01234567890][01234567890][0][0123456789][0123456789]' ]]; then
  ok "r92-a3-002 counts >= 2^31 and saturated huge counts"
else
  no "r92-a3-002 large counts got [$got]"
fi
# Data past 3 GiB in a sparse file (truncate makes holes; nothing is written).
if truncate -s 3G "$d/img" 2>/dev/null; then
  printf 'PAYLOAD\n' >> "$d/img"
  got=$(/usr/bin/timeout 20 "$BX" -c 'PATH=; tail -c +3221225473 "$1"; tail -c 8 "$1"' _ "$d/img" 2>&1)
  rm -f "$d/img"
  if [[ $got == $'PAYLOAD\nPAYLOAD' ]]; then
    ok "r92-a3-002 tail -c +3221225473 on a 3 GiB sparse file"
  else
    no "r92-a3-002 sparse file got [$got]"
  fi
fi

# r92-a3-004: -f on several files prints a header only when the output
# switches files, and -n 0 -f still prints the initial (empty) headers.
got=$(/usr/bin/timeout 20 "$BX" -c 'PATH=; cd "$1" || exit
  nap(){ read -t "$1" <> <(:) || :; }
  echo a > f1; echo b > f2
  tail -f -s 0.2 f1 f2 > o1 & p=$!; nap 0.6; echo c >> f2; nap 0.5; echo d >> f2; nap 0.5
  echo e >> f1; nap 0.6; kill $p; wait $p
  echo a > g1; echo b > g2
  tail -n 0 -f -s 0.2 g1 g2 > o2 & p=$!; nap 0.6; echo x >> g1; nap 0.5; echo y >> g1; nap 0.6
  kill $p; wait $p
  printf "%s|" "$(< o1)" "$(< o2)"' _ "$d" 2>/dev/null)
want=$'==> f1 <==\na\n\n==> f2 <==\nb\nc\nd\n\n==> f1 <==\ne|==> g1 <==\n\n==> g2 <==\n\n==> g1 <==\nx\ny|'
if [[ $got == "$want" ]]; then
  ok "r92-a3-004 follow headers only on a file switch, -n 0 keeps initial headers"
else
  no "r92-a3-004 follow headers got [$got]"
fi

echo "tail-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
