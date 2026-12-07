#!/usr/bin/env bash
# tests/diff-check.sh [BINARY] — final-newline-only difference must differ
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
B(){ "$BX" -c 'PATH=; "$@"' _ "$@"; }

t=$(B type -t diff 2>/dev/null) || t=
[[ $t == builtin ]] && ok "diff is a builtin with empty PATH" || no "type -t diff -> '$t'"

printf 'a' > "$d/input"
printf 'a\n' > "$d/input-newline"
B diff "$d/input" "$d/input-newline" >/dev/null 2>"$d/err"; rc=$?
if [[ $rc != 0 ]]; then
  ok "diff reports files that differ only in the final newline"
else
  no "diff equal rc=$rc err=$(cat "$d/err")"
fi
if [[ -x /usr/bin/diff ]]; then
  /usr/bin/diff "$d/input" "$d/input-newline" >/dev/null 2>"$d/gerr"; grc=$?
  [[ $grc != 0 ]] && ok "GNU diff also reports the newline difference" || no "GNU rc=$grc"
fi

# `-` is stdin. Two minuses compare the same input without consuming it.
printf 'hello\n' > "$d/f"
rc=0
printf 'hello\n' | "$BX" -c 'PATH=; diff - "$1"' _ "$d/f" >/dev/null 2>"$d/err" || rc=$?
if [[ $rc == 0 ]]; then
  ok "diff - f with matching stdin -> 0"
else
  no "diff - f rc=$rc err=$(tr '\n' ' ' < "$d/err")"
fi

rc=0
printf 'hello\n' | "$BX" -c 'PATH=; diff "$1" -' _ "$d/f" >/dev/null 2>"$d/err" || rc=$?
if [[ $rc == 0 ]]; then
  ok "diff f - with matching stdin -> 0"
else
  no "diff f - rc=$rc err=$(tr '\n' ' ' < "$d/err")"
fi

rc=0
printf 'hello\n' | "$BX" -c 'PATH=; diff - -' >/dev/null 2>"$d/err" || rc=$?
if [[ $rc == 0 ]]; then
  ok "diff - - compares stdin with itself -> 0"
else
  no "diff - - rc=$rc err=$(tr '\n' ' ' < "$d/err")"
fi

rc=0
printf 'hello\n' | "$BX" -c 'PATH=; diff - - || exit; IFS= read -r line; [[ $line == hello ]]' \
  >/dev/null 2>"$d/err" || rc=$?
if [[ $rc == 0 ]]; then
  ok "diff - - leaves stdin available to the shell"
else
  no "diff - - consumed stdin rc=$rc"
fi

printf 'a\n' > "$d/f"
rc=0
printf 'b\n' | "$BX" -c 'PATH=; diff - "$1"' _ "$d/f" >/dev/null 2>"$d/err" || rc=$?
if [[ $rc == 1 ]]; then
  ok "diff - f with different stdin -> 1"
else
  no "diff - f differ rc=$rc (want 1) err=$(tr '\n' ' ' < "$d/err")"
fi

# -p/--show-c-function alone selects context format; an explicit style wins.
printf 'int f()\n{\n1\n2\n3\n4\n5\n}\n' > "$d/c1.c"
printf 'int f()\n{\n1\n2\n3\nX\n5\n}\n' > "$d/c2.c"
for o in -p --show-c-function; do
  rc=0; out=$(B diff "$o" --label a --label b "$d/c1.c" "$d/c2.c" 2>&1) || rc=$?
  want=$'*** a\n--- b\n*************** int f()\n*** 3,8 ****'
  if [[ $rc == 1 && $(head -4 <<<"$out") == "$want" ]]; then
    ok "diff $o alone writes a context diff with the function heading"
  else
    no "diff $o rc=$rc out=$(head -4 <<<"$out" | tr '\n' '|')"
  fi
done
for o in --normal -e; do
  rc=0; out=$(B diff -p "$o" "$d/c1.c" "$d/c2.c" 2>&1) || rc=$?
  [[ $rc == 1 && $(head -1 <<<"$out") == 6c* ]] && ok "diff -p $o keeps the explicit style" \
    || no "diff -p $o rc=$rc out=$(head -2 <<<"$out" | tr '\n' '|')"
done
rc=0; out=$(B diff -p -U1 "$d/c1.c" "$d/c2.c" 2>&1) || rc=$?
[[ $rc == 1 && $(sed -n 3p <<<"$out") == '@@ -5,3 +5,3 @@ int f()' ]] && ok "diff -p -U1 stays unified" \
  || no "diff -p -U1 rc=$rc out=$(sed -n 3p <<<"$out")"

# Context headers keep the ctime layout only in the C and POSIX locales.
# C.UTF-8 is a separate locale on GNU systems, and musl reports it as "C"
# for LC_TIME, so it must still get the ISO form (r90-a2-001).
printf 'a\n' > "$d/tx"; printf 'b\n' > "$d/ty"
touch -d '@1767225600' "$d/tx" "$d/ty"
iso=$'*** tx\t2026-01-01 00:00:00.000000000 +0000'
trad=$'*** tx\tThu Jan  1 00:00:00 2026'
for e in LC_ALL=C LC_ALL=POSIX LANG=C LC_ALL=C.UTF-8 LANG=C.UTF-8 LC_TIME=C.UTF-8 \
         LC_ALL=C.utf8 'LC_ALL=C LANG=C.UTF-8'; do
  want=$iso; case $e in LC_ALL=C|LC_ALL=POSIX|LANG=C|'LC_ALL=C LANG=C.UTF-8') want=$trad ;; esac
  # shellcheck disable=SC2086 # $e holds one or two NAME=VALUE words
  out=$(cd "$d" && env -i TZ=UTC $e "$BX" -c 'PATH=; diff -c tx ty' 2>&1 | head -1)
  [[ $out == "$want" ]] && ok "diff -c header with $e" || no "diff -c header with $e: '$out'"
done

echo "diff-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))

