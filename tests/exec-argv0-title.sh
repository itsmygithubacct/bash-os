#!/usr/bin/env bash
# tests/exec-argv0-title.sh [BINARY]
# r80-a3-008. `exec -a NAME sleep T` reaches the image's /bin shim, a "#!"
# bash script, and the kernel starts it as "/bin/bash /bin/sleep T": NAME
# is gone, so ps -o args, /proc/PID/cmdline and pgrep -f showed "sleep T"
# where an exec'd program shows "NAME T". The exec now hands NAME to the
# script's shell, whose bashproctitle shows it as argv[0]; comm stays
# "sleep". The handoff string never reaches the script's children or its
# /proc/PID/environ, is not passed to a program that is not a "#!" bash
# script, and a name other than the script's own is left alone. Where the
# C library can be preloaded, a second run refuses PR_SET_MM, so the line
# is set in place (kernels without checkpoint/restore support). A private
# shim fixture (as in proctitle-check.sh) is reached through PATH; each
# run starts and stops only its own sleeps, with a value unique to the
# run. Nothing outside a private directory changes.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'exec-argv0-title: missing %s\n' "$BX" >&2; exit 1; }
kind=$("$BX" --norc -c 'PATH=; type -t bashproctitle' 2>/dev/null)
[[ $kind == builtin ]] || { echo "exec-argv0-title: SKIP (bashproctitle is not a builtin)"; exit 0; }
[[ -r /proc/self/stat ]] || { echo "exec-argv0-title: SKIP (no /proc)"; exit 0; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
t="80.$(( $$ % 89 + 10 ))8"
mkdir "$d/bin"
# The shim: title from $0's base name, then the builtin of that name.
cat > "$d/bin/_shim" <<EOF
#!$BX
cmd=\${0##*/}
case \$cmd in
  other) builtin bashproctitle -- renamed "\$@" 2>/dev/null; builtin sleep "\$@" ;;
  *) builtin bashproctitle -- "\$cmd" "\$@" 2>/dev/null; builtin "\$cmd" "\$@" ;;
esac
EOF
chmod 755 "$d/bin/_shim"
ln -s _shim "$d/bin/sleep"; ln -s _shim "$d/bin/printenv"; ln -s _shim "$d/bin/other"

# Run with PATH reaching the shim; the checks use this tree's tools, which
# an empty PATH keeps as builtins.
cat > "$d/script" <<'EOF'
pause(){ read -r -t "$1" <> <(:) || true; }
line(){ tr '\0' '|' < /proc/$1/cmdline; }
long=a-worker-name-much-longer-than-the-shim-line
(exec -a my80name sleep "$T") & a=$!
(exec -a "$long" sleep "$T") & b=$!
(exec sleep "$T") & c=$!
(exec -a my80name other "$T") & e=$!
pause 0.4
PATH=
printf 'cmdline=%s\n' "$(line $a)"
printf 'args=%s\n' "$(ps -o args= -p $a)"
printf 'comm=%s\n' "$(ps -o comm= -p $a)"
printf 'pgrep-f=%s\n' "$(pgrep -f "^my80name $T\$" | grep -cx $a)"
printf 'environ=%s\n' "$(tr '\0' '\n' < /proc/$a/environ | grep -c '^BASHOS_EXEC_ARGV0=')"
printf 'long=%s\n' "$(ps -o args= -p $b)"
printf 'plain=%s\n' "$(ps -o args= -p $c)"
printf 'other=%s\n' "$(ps -o args= -p $e)"
kill $a $b $c $e; wait
PATH=$SHIM
printf 'child=%s\n' "$( (exec -a pe printenv BASHOS_EXEC_ARGV0); echo "rc=$?")"
printf 'binary=%s\n' "$( (exec -a nm "$BX" --norc -c 'printenv BASHOS_EXEC_ARGV0; echo "rc=$?"') )"
printf 'shell=%s\n' "${BASHOS_EXEC_ARGV0-unset}"
EOF
run(){ (cd "$d" && env -i ${1:+LD_PRELOAD="$1"} T="$t" BX="$BX" SHIM="$d/bin" \
  PATH="$d/bin" "$BX" --norc "$d/script" 2>&1); }
want="cmdline=my80name $t|
args=my80name $t
comm=sleep
pgrep-f=1
environ=0
long=a-worker-name-much-longer-than-the-shim-line $t
plain=sleep $t
other=renamed $t
child=rc=1
binary=rc=1
shell=unset"
# A new block from PR_SET_MM_MAP holds separate strings, as exec does.
mapped=${want/"cmdline=my80name $t|"/"cmdline=my80name|$t|"}
pass=0 fail=0
check(){
  if [[ $2 == "$want" || $2 == "$mapped" ]]; then pass=$((pass + 1))
  else fail=$((fail + 1)); printf 'FAIL %s\nwant: %q\ngot:  %q\n' "$1" "$want" "$2"; fi
}
check default "$(run '')"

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
    got=$(run "$d/noprctl.so")
    # In place, ARGV0 keeps a string of its own (r89-a3-002: as one string
    # "my80name T", pidof matched it by comm only), followed by the NULs
    # that pad the shell's old line, so it is not the new block.
    pad=${got%%$'\n'*}
    if [[ $pad == "cmdline=my80name|$t||"* && ${pad#"cmdline=my80name|$t|"} != *[!\|]* \
          && ${got#*$'\n'} == "${mapped#*$'\n'}" ]]; then pass=$((pass + 1))
    else fail=$((fail + 1)); printf 'FAIL in-place\nwant: %q\ngot:  %q\n' "$mapped (padded)" "$got"; fi
  else
    echo "exec-argv0-title: in-place arm skipped (no shared object)"
  fi
else
  echo "exec-argv0-title: in-place arm skipped (static binary or no cc/readelf)"
fi

echo "exec-argv0-title: $pass passed, $fail failed"
[[ $fail == 0 ]]
