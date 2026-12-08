#!/bin/bash
# r98-c-006: a standalone builtin's abbreviated long option is rewritten to
# the full name before the builtin runs (config/longopt-expand.inc), and the
# word it replaces is freed. "$_" is bound to the command's last word after
# the builtin returns; it must still be the word as the shell expanded it
# ("--ini", as for the GNU program), not memory the rewrite freed. Covers a
# trailing abbreviated option, one with "=VALUE", an option the builtin then
# rejects, the builtin and command builtins, and many runs in one shell
# (freed memory gets reused). Under an AddressSanitizer build any sanitizer
# report fails the check.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-c-006.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { pass=$((pass+1)); }
bad() { fail=$((fail+1)); printf 'FAIL %s\n' "$*"; }
printf '\ta\tb\n' > "$d/in"

# run LABEL EXPECTED SCRIPT: SCRIPT's stdout must be EXPECTED and its
# stderr free of sanitizer reports.
run() {
  local label=$1 want=$2 got
  got=$(cd "$d" && ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=0} \
        "$bash" -c "$3" 2>"$d/err")
  if grep -q 'Sanitizer' "$d/err"; then
    bad "$label: sanitizer report"; sed -n '1,12p' "$d/err"
  elif [[ $got != "$want" ]]; then
    bad "$label"; printf '  want: %q\n  got:  %q\n' "$want" "$got"
  else
    ok
  fi
}

have() { [[ $("$bash" -c "type -t $1" 2>/dev/null) == builtin ]]; }

if have expand; then
  run 'expand trailing --ini' $'        a\tb\n[--ini]' \
    'expand in --ini; echo "[$_]"'
  run 'expand trailing --tab=4' $'    a   b\n[--tab=4]' \
    'expand in --tab=4; echo "[$_]"'
  run 'expand rejected --ini=1' '[--ini=1] 1' \
    'expand in --ini=1 2>/dev/null; echo "[$_] $?"'
  run 'builtin expand --ini' $'        a\tb\n[--ini]' \
    'builtin expand in --ini; echo "[$_]"'
  run 'command expand --ini' $'        a\tb\n[--ini]' \
    'command expand in --ini; echo "[$_]"'
  run 'expand --ini 300 times' 'ok' \
    'for ((i = 0; i < 300; i++)); do
       expand in --ini >/dev/null
       [[ $_ == --ini ]] || { echo "bad $i: $_"; exit 1; }
       x=$(printf "%300s" "$i")
     done; echo ok'
  run 'expand option not last' $'        a\tb\n[in]' \
    'expand --ini in; echo "[$_]"'
fi
if have unexpand; then
  printf '        a        b\n' > "$d/sp"
  run 'unexpand trailing --fir' $'\ta        b\n[--fir]' \
    'unexpand sp --fir; echo "[$_]"'
fi
if have cut; then
  printf 'a:b\nc\n' > "$d/cd"
  run 'cut trailing --only' $'a\n[--only]' \
    'cut -d: -f1 cd --only; echo "[$_]"'
fi

printf 'r98-c-006: %s passed, %s failed\n' "$pass" "$fail"
[[ $fail == 0 && $pass -gt 0 ]]
