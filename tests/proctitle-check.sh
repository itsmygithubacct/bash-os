#!/usr/bin/env bash
# tests/proctitle-check.sh [BINARY]
# r76-a3-008: a /bin link to the bashy-box shim script starts as
# "/bin/bash /bin/NAME ARGS", so ps -o args, /proc/PID/cmdline, pgrep -f and
# pkill -f missed "NAME ARGS". bashproctitle rewrites the shell's own
# argument area. A private shim fixture here (a script whose "#!" line is
# BINARY, reached through links) calls it the way the shim should, starts a
# private sleep through PATH, and checks what the kernel, this tree's ps,
# pgrep, pkill and pidof (and procps, when installed) read; that the
# environment, $0 and "$@" are unchanged; that later libc and getopt
# diagnostics name the command; and that a line too long for the area
# changes nothing and prints nothing.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "proctitle-check: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t bashproctitle' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "proctitle-check: SKIP (bashproctitle is not a builtin)"; exit 0; }
[[ -r /proc/self/stat ]] || { echo "proctitle-check: SKIP (no /proc)"; exit 0; }

mkdir -p "$HERE/build"
work=$(mktemp -d "$HERE/build/.proctitle-check.XXXXXX")
pids=()
cleanup() {
  local p
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null; done
  rm -rf "$work"
}
trap cleanup EXIT
umask 077
export LC_ALL=C
mkdir "$work/bin"

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
pause(){ read -r -t "$1" <> <(:) || true; }
# The image's tools, as builtins with an empty PATH.
img(){ "$BX" --noprofile --norc -c 'PATH=; "$@"' bash "$@"; }

# The shim: name from $0, title, then the builtin of that name run with
# `builtin`, as the image's _bash_shim does (by name, PATH would find this
# shim again); sleep for the long name, which has none.
cat > "$work/bin/_shim" <<EOF
#!$BX
cmd=\${0##*/}
builtin bashproctitle -- "\$cmd" "\$@" 2>/dev/null
echo "\$?" > "$work/title-rc.\$\$"
case \$cmd in sleepwithalongname) builtin sleep "\$1" ;; *) builtin "\$cmd" "\$@" ;; esac
EOF
chmod 755 "$work/bin/_shim"
ln -s _shim "$work/bin/sleep"

# Start "sleep T" by PATH lookup, as sh -c 'exec sleep T' does, and wait
# for the shim to retitle it. T is unique to this run.
t="47.$(( $$ % 89 + 10 ))1"
start() { # NAME ARG...
  PATH="$work/bin" "$BX" --noprofile --norc -c 'exec "$@"' bash "$@" &
  pid=$!; pids+=("$pid")
  local i
  for (( i = 0; i < 100; i++ )); do
    [[ -e $work/title-rc.$pid ]] && break
    pause 0.05
  done
}

start sleep "$t"
printf 'sleep %s\0' "$t" > "$work/want-cmdline"
# /proc files report size 0, which cmp would take as a difference.
cat "/proc/$pid/cmdline" > "$work/got-cmdline"
if cmp -s "$work/want-cmdline" "$work/got-cmdline"; then
  ok "/proc/PID/cmdline is 'sleep $t\\0'"
else
  no "/proc/PID/cmdline: $(od -An -c "/proc/$pid/cmdline" | tr -s ' \n' ' ' | cut -c1-200)"
fi
rc=$(< "$work/title-rc.$pid"); [[ $rc == 0 ]] && ok "bashproctitle status 0" || no "bashproctitle status $rc"
got=$(img ps -o args= -p "$pid"); [[ $got == "sleep $t" ]] && ok "ps -o args" || no "ps -o args: [$got]"
got=$(img ps -o comm= -p "$pid"); [[ $got == sleep ]] && ok "ps -o comm unchanged" || no "ps -o comm: [$got]"
got=$(img pgrep -f "^sleep $t\$"); [[ $got == "$pid" ]] && ok "pgrep -f ^sleep T\$" || no "pgrep -f: [$got]"
got=$(img pgrep -x sleep | grep -cx "$pid"); [[ $got == 1 ]] && ok "pgrep -x sleep" || no "pgrep -x sleep: $got"
got=$(img pidof sleep | tr ' ' '\n' | grep -cx "$pid"); [[ $got == 1 ]] && ok "pidof sleep" || no "pidof sleep: $got"
if command -v ps >/dev/null && ps -o args= -p $$ >/dev/null 2>&1; then
  got=$(command ps -o args= -p "$pid"); [[ $got == "sleep $t" ]] && ok "host ps -o args" || no "host ps -o args: [$got]"
fi
if command -v pgrep >/dev/null; then
  got=$(command pgrep -f "^sleep $t\$"); [[ $got == "$pid" ]] && ok "host pgrep -f" || no "host pgrep -f: [$got]"
fi
img pkill -f "^sleep $t\$"; rc=$?
st=0; wait "$pid" 2>/dev/null || st=$?
[[ $rc == 0 && $st == 143 ]] && ok "pkill -f ends it (wait 143)" || no "pkill -f rc=$rc wait=$st"

# A name longer than comm with arguments keeps NUL separators; the area's
# padding NULs must not show as trailing spaces in ps or pgrep.
ln -s _shim "$work/bin/sleepwithalongname"
start sleepwithalongname "$t" "a b"
printf 'sleepwithalongname\0%s\0a b\0' "$t" > "$work/want-prefix"
n=$(stat -c %s "$work/want-prefix")
head -c "$n" "/proc/$pid/cmdline" > "$work/got-prefix"
rest=$(tail -c +"$((n + 1))" "/proc/$pid/cmdline" | tr -d '\0' | wc -c)
if cmp -s "$work/want-prefix" "$work/got-prefix" && [[ $rest == 0 ]]; then
  ok "long name keeps separators, NUL padding only"
else
  no "long name cmdline: $(od -An -c "/proc/$pid/cmdline" | tr -s ' \n' ' ' | cut -c1-200)"
fi
got=$(img ps -o args= -p "$pid"); [[ $got == "sleepwithalongname $t a b" ]] && ok "ps -o args drops padding" || no "ps -o args: [$got]"
got=$(img pgrep -f "alongname $t a b\$"); [[ $got == "$pid" ]] && ok "pgrep -f ...\$ past padding" || no "pgrep -f: [$got]"
got=$(img pidof sleepwithalongname | tr ' ' '\n' | grep -cx "$pid"); [[ $got == 1 ]] && ok "pidof long name" || no "pidof long name: $got"
kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null

# Inside the retitled shell: environment, $0, "$@", shell_name (\s) and
# libc's program name, plus getopt diagnostics from builtins.
cat > "$work/bin/_probe" <<EOF
#!$BX
cmd=\${0##*/}
e1=\$(cksum < /proc/\$\$/environ)
builtin bashproctitle -- "\$cmd" "\$@"
echo "rc=\$?"
e2=\$(cksum < /proc/\$\$/environ)
[[ \$e1 == "\$e2" ]] && echo env-same || echo env-changed
printf 'zero=%s args=%s\n' "\$0" "\$*"
s='\\s'; printf 'shell=%s\n' "\${s@P}"
PATH=
losetup -Z 2>&1 | head -1
opt -o a -- -Z 2>&1 | head -1
EOF
chmod 755 "$work/bin/_probe"
ln -s _probe "$work/bin/ionice"
probe_so=
if command -v cc >/dev/null; then
  cat > "$work/probe.c" <<'EOF'
#define _GNU_SOURCE
#include <err.h>
#include <errno.h>
#include <stdio.h>
__attribute__((destructor)) static void at_exit_probe (void)
{
  fprintf (stderr, "full=%s\n", program_invocation_name);
  warnx ("warnx-probe");
}
EOF
  cc -shared -fPIC -o "$work/probe.so" "$work/probe.c" 2>/dev/null && probe_so=$work/probe.so
fi
out=$(cd "$work" && PATH="$work/bin" LD_PRELOAD=$probe_so "$BX" --noprofile --norc \
  -c 'exec ionice -c 3 "two words"' bash 2>&1)
printf '%s\n' "$out" > "$work/probe.out"
want_shell=$(basename "$BX")
grep -qx 'rc=0' <<<"$out" && ok "probe retitled" || no "probe status: $out"
grep -qx 'env-same' <<<"$out" && ok "environment area unchanged" || no "environment changed"
grep -qx "zero=$work/bin/ionice args=-c 3 two words" <<<"$out" && ok "\$0 and \$@ unchanged" \
  || no "\$0/\$@: $(grep '^zero=' <<<"$out")"
grep -qx "shell=$want_shell" <<<"$out" && ok "shell_name kept (\\s is $want_shell)" \
  || no "shell_name: $(grep '^shell=' <<<"$out")"
grep -qx "losetup: invalid option -- 'Z'" <<<"$out" && ok "losetup getopt message" \
  || no "losetup: $(grep -i losetup <<<"$out")"
grep -qx "getopt: invalid option -- 'Z'" <<<"$out" && ok "opt getopt message" \
  || no "opt: $(grep -i getopt <<<"$out")"
if [[ -n $probe_so ]] && grep -q '^full=' <<<"$out"; then
  grep -qx 'full=ionice' <<<"$out" && ok "program_invocation_name is the command" \
    || no "program_invocation_name: $(grep '^full=' <<<"$out")"
  grep -qx 'ionice: warnx-probe' <<<"$out" && ok "warnx names the command" \
    || no "warnx: $(grep 'warnx-probe' <<<"$out")"
else
  echo "  SKIP  libc program name (no cc, or $BX does not load LD_PRELOAD)"
fi

# Too long for the area: status 1, no output, nothing changed.
out=$("$BX" --noprofile --norc -c '
  a=$(cksum < /proc/$$/cmdline)
  printf -v s "%*s" 70000 ""
  bashproctitle x "${s// /y}" 2>&1; rc=$?
  b=$(cksum < /proc/$$/cmdline)
  echo "rc=$rc same=$([[ $a == "$b" ]] && echo 1 || echo 0)"' 2>&1)
[[ $out == "rc=1 same=1" ]] && ok "too long: status 1, silent, unchanged" || no "too long: [$out]"
out=$("$BX" --noprofile --norc -c 'bashproctitle 2>/dev/null; echo "rc=$?"' 2>&1)
[[ $out == rc=2 ]] && ok "no NAME: status 2" || no "no NAME: [$out]"

echo "proctitle-check: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
