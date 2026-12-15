#!/usr/bin/env bash
# tests/utility-environ.sh [BINARY]
# r79-a3-005. A utility builtin that runs in a forked copy of the shell
# ("V=1 sleep T &", "export V; sleep T &", a pipeline element) shows in
# /proc/PID/environ, and so to ps e, the environment an exec would have
# passed it: its prefix assignments, variables exported after the shell
# started and _. The shell's own /proc/PID/environ and variables are
# unchanged. Where the C library can be preloaded, a second run makes the
# kernel call for a new block fail, so the variables are written over the
# environment area the kernel gave the shell (the path kernels without
# checkpoint/restore support take). Each run starts and stops only its
# own processes, with values unique to the run. Nothing outside a private
# directory changes.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'utility-environ: missing %s\n' "$BX" >&2; exit 1; }
kind=$("$BX" --norc -c 'PATH=; type -t bashproctitle' 2>/dev/null)
[[ $kind == builtin ]] || { echo "utility-environ: SKIP (bashproctitle is not a builtin)"; exit 0; }
[[ -r /proc/self/environ ]] || { echo "utility-environ: SKIP (no /proc)"; exit 0; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
t="79.$(( $$ % 89 + 10 ))5"

# An empty PATH keeps the builtins; _ is long, as a parent shell leaves it,
# so the area has room for the prefix assignment.
cat > "$d/script" <<'EOF'
PATH=
pause(){ read -r -t "$1" <> <(:) || true; }
env_of(){ tr '\0' '\n' < /proc/$1/environ | grep -E "^($2)=" | sort | tr '\n' '|'; }
R79P=pre sleep "$T" & a=$!
export R79X=exp; sleep "$T" & b=$!
( R79Q=pipe sleep "$T" | tail -n1 ) 2>/dev/null & sub=$!
pause 0.3
c=$(pgrep -f -P $sub "^sleep $T\$")
printf 'prefix=%s\n' "$(env_of $a 'R79P|R79X|KEEP|_')"
printf 'export=%s\n' "$(env_of $b 'R79P|R79X|KEEP')"
printf 'pipe=%s\n' "$(env_of $c 'R79Q|R79X|KEEP')"
printf 'args=%s\n' "$(ps -o args= -p $a)"
printf 'ps-e=%s\n' "$(ps e -o args= -p $a | grep -o 'R79P=pre')"
printf 'self=%s\n' "$(env_of $$ 'R79P|R79Q|R79X|KEEP')"
printf 'twice=%s\n' "$(for p in $a $b $c; do tr '\0' '\n' < /proc/$p/environ | grep . | sort | uniq -d; done | wc -l)"
printf 'vars=[%s][%s]\n' "${R79P-unset}" "$R79X"
kill $a $b $c 2>/dev/null; wait
EOF
run(){ (cd "$d" && env -i ${1:+LD_PRELOAD="$1"} T="$t" KEEP=keep ${3:+R79BIG="$3"} \
  _="${2:-/a/path/long/enough/to/leave/room/for/the/prefix}" "$BX" --norc "$d/script" 2>&1); }
want="prefix=KEEP=keep|R79P=pre|_=sleep|
export=KEEP=keep|R79X=exp|
pipe=KEEP=keep|R79Q=pipe|R79X=exp|
args=sleep $t
ps-e=R79P=pre
self=KEEP=keep|
twice=0
vars=[unset][exp]"
pass=0 fail=0
check(){
  if [[ $2 == "$want" ]]; then pass=$((pass + 1))
  else fail=$((fail + 1)); printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$1" "$want" "$2"; fi
}
check new-block "$(run '')"

# The in-place path: a preloaded prctl that refuses PR_SET_MM.
if command -v cc >/dev/null \
   && LC_ALL=C readelf -l "$BX" 2>/dev/null | grep -q 'program interpreter'; then
  cat > "$d/noprctl.c" <<'EOF'
#define _GNU_SOURCE
#include <stdarg.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
int prctl (int op, ...)
{
  va_list ap; unsigned long a[4]; int i;
  va_start (ap, op);
  for (i = 0; i < 4; i++) a[i] = va_arg (ap, unsigned long);
  va_end (ap);
  if (op == 35) { errno = EINVAL; return -1; }
  return syscall (SYS_prctl, op, a[0], a[1], a[2], a[3]);
}
EOF
  if cc -shared -fPIC -o "$d/noprctl.so" "$d/noprctl.c" 2>/dev/null; then
    check in-place "$(run "$d/noprctl.so")"
    # No room to spare: the new strings come first, none twice.
    got=$(run "$d/noprctl.so" x "$(printf '%0200d' 0)")
    if [[ $got == *'prefix='*'R79P=pre|'* && $got == *$'\ntwice=0\n'* ]]; then
      pass=$((pass + 1))
    else
      fail=$((fail + 1)); printf 'FAIL in-place-full\ngot: %q\n' "$got"
    fi
  else
    echo "utility-environ: in-place arm skipped (no shared object)"
  fi
else
  echo "utility-environ: in-place arm skipped (static binary or no cc/readelf)"
fi

echo "utility-environ: $pass passed, $fail failed"
[[ $fail == 0 ]]
