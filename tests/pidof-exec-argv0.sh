#!/usr/bin/env bash
# tests/pidof-exec-argv0.sh [BINARY]
# r89-a3-002. pidof names a program by argv[0]: a utility started with
# `exec -a NAME sleep T' is found by `pidof NAME', and `pidof sleep' does
# not list it, though its comm is still "sleep". On a kernel without
# PR_SET_MM_MAP the shim's bashproctitle wrote "NAME T" as one string,
# which pidof reads as a setproctitle line and matches by comm, so pidof
# NAME found nothing and pidof sleep found the process. A private shim
# fixture (as in exec-argv0-title.sh) is reached through PATH; the run
# starts and stops only its own sleeps. Where the C library can be
# preloaded, a second run refuses PR_SET_MM, as such a kernel does.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'pidof-exec-argv0: missing %s\n' "$BX" >&2; exit 1; }
for b in bashproctitle pidof; do
  kind=$("$BX" --norc -c "PATH=; type -t $b" 2>/dev/null)
  [[ $kind == builtin ]] || { echo "pidof-exec-argv0: SKIP ($b is not a builtin)"; exit 0; }
done
[[ -r /proc/self/stat ]] || { echo "pidof-exec-argv0: SKIP (no /proc)"; exit 0; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
t="89.$(( $$ % 89 + 10 ))2"
mkdir "$d/bin"
cat > "$d/bin/_shim" <<EOF
#!$BX
cmd=\${0##*/}
builtin bashproctitle -- "\$cmd" "\$@" 2>/dev/null
builtin "\$cmd" "\$@"
EOF
chmod 755 "$d/bin/_shim"
ln -s _shim "$d/bin/sleep"

cat > "$d/script" <<'EOF'
pause(){ read -r -t "$1" <> <(:) || true; }
has(){ tr ' ' '\n' <<<"$1" | grep -cx "$2"; }
sleep "$T" & c=$!
(exec -a fixb89 sleep "$T") & b=$!
(exec -a /opt/fixb89/fixpath sleep "$T") & p=$!
pause 0.4
PATH=
s=$(pidof sleep)
printf 'sleep-plain=%s\n' "$(has "$s" $c)"
printf 'sleep-renamed=%s\n' "$(has "$s" $b)"
out=$(pidof fixb89); printf 'name=%s rc=%s\n' "${out//$b/B}" $?
out=$(pidof fixpath); printf 'base=%s rc=%s\n' "${out//$p/P}" $?
pidof nosuch89name; printf 'none rc=%s\n' $?
kill $c $b $p; wait
EOF
run(){ (cd "$d" && env -i ${1:+LD_PRELOAD="$1"} T="$t" PATH="$d/bin" "$BX" --norc "$d/script" 2>&1); }
want="sleep-plain=1
sleep-renamed=0
name=B rc=0
base=P rc=0
none rc=1"
pass=0 fail=0
check(){
  if [[ $2 == "$want" ]]; then pass=$((pass + 1))
  else fail=$((fail + 1)); printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$1" "$want" "$2"; fi
}
check default "$(run '')"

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
  else
    echo "pidof-exec-argv0: in-place arm skipped (no shared object)"
  fi
else
  echo "pidof-exec-argv0: in-place arm skipped (static binary or no cc/readelf)"
fi

echo "pidof-exec-argv0: $pass passed, $fail failed"
[[ $fail == 0 ]]
