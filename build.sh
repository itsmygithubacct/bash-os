#!/usr/bin/env bash
# build.sh — build a standalone bash-os: GNU bash with the loadables in
# config/bash-loadables.list compiled in as static builtins, indistinguishable
# from bash's own (`type ls` says "ls is a shell builtin"). No busybox, no
# coreutils, no forks for the commands it covers.
#
# The technique (originally the upstream bash-os build tree's; see
# docs/PROVENANCE.md):
#   1. copy each listed loadable into bash's builtins/, rewriting its relative
#      includes and un-static-ing NAME_builtin / NAME_doc;
#   2. add NAME.o to OFILES in builtins/Makefile.in so it lands in libbuiltins.a;
#   3. after mkbuiltins generates builtins.c / builtext.h, append extern decls
#      and splice rows into shell_builtins[]. bash 5.3 computes num_shell_builtins
#      from sizeof(), so nothing else changes.
#
# Usage: ./build.sh [--profile NAME | --level N | --list FILE]
#                  [--include NAMES] [--include-list FILE] [--exclude NAMES]
#                  [--name TAG] [--static] [--deps-prefix DIR] [--no-strip] [--clean]
# Use --help for selection rules and --list-profiles for available profiles.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); cd "$HERE"
source config/versions.sh
source config/loadables.sh

die(){ echo "build.sh: $*" >&2; exit 1; }
BASHOS_VERSION=$(<VERSION)
[[ $BASHOS_VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "VERSION must be MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH.FIX"
say(){ echo "build.sh: $*"; }
usage(){
  cat <<'HELP'
Usage: ./build.sh [selection] [build options]

Selection (default: --profile full):
  --profile NAME       shell, pure, core, device, server, desktop, full
  --level N            0=shell, 1=pure, 2=core, 3=device, 4=server, 5=full
  --list FILE          exact NAME[|SHORT-DOC] inclusion list, instead of a profile
  --include NAMES      add comma/space-separated names; repeatable
  --include-list FILE  add entries from an inclusion list; repeatable
  --exclude NAMES      remove comma/space-separated names; repeatable
  --name TAG           output as out/bash-TAG (plus -static and target directory)
  --list-profiles      show levels, command counts and descriptions, then exit
  --list-loadables     show available commands and their short help, then exit
  --print-list         print the exact resolved inclusion list, then exit
  --show-config        print the selection, helper and library plan as JSON, then exit

With --include/--include-list alone the base is empty. With an explicit profile
or --list, they add to that base. Exclusions apply last. Required companion
builtins must be selected explicitly. GNU Bash's own builtins are always present.
Customized outputs receive a content-derived name unless --name is supplied.

Build options:
  --static             link a static executable
  --deps-prefix DIR    use target headers and libraries prepared by build-deps.sh
  --perl-prefix DIR    use an existing static Perl installation for bashperl
  --python-prefix DIR  use an existing static CPython installation for bashpython
  --no-strip           retain symbols
  --clean              force rebuilding
  --help               show this help
Selecting bashperl builds pinned static libperl automatically on native builds.
Selecting bashpython builds pinned static libpython automatically on native builds.
Environment: CC, JOBS, CFLAGS, CPPFLAGS, LOCAL_LIBS, LDFLAGS_EXTRA,
CONFIGURE_EXTRA, STRIPTOOL, OBJCOPY, BASH_TARBALL, EXTRA_LOADABLES (space-separated source directories).
BASHOS_KDIR=DIR also builds the kernel authority modules and their native
helpers against the prepared kernel build tree DIR, into out/authority (or
BASHOS_AUTHORITY_OUT); see kernel/bashos-auth/DEPLOY.txt. Unset: not built.
HELP
}
# Opt-in: nothing here runs unless BASHOS_KDIR names a kernel build tree.
build_authority(){
  [[ -n ${BASHOS_KDIR:-} ]] || return 0
  local out="${BASHOS_AUTHORITY_OUT:-$HERE/out/authority}"
  say "kernel authority -> ${out#$HERE/}"
  rm -rf "$out"
  "$HERE/kernel/bashos-auth/tools/build-authority.sh" --kdir "$BASHOS_KDIR" --out "$out" \
    --jobs "${JOBS:-$(nproc)}" || die "kernel authority build failed"
}
STATIC=0; STRIP=1; CLEAN=0; DEPS_PREFIX=""; PERL_PREFIX=""; PYTHON_PREFIX=""; INFO=""; SELECT_ARGS=()
while [[ $# -gt 0 ]]; do case "$1" in
  --*=*) set -- "${1%%=*}" "${1#*=}" "${@:2}" ;;
  --profile|--level|--list|--include|--include-list|--exclude|--name)
    [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "$1 requires an argument"
    SELECT_ARGS+=("$1" "$2"); shift 2 ;;
  --deps-prefix)
    [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "$1 requires a directory"
    DEPS_PREFIX=$(cd "$2" && pwd); shift 2 ;;
  --perl-prefix)
    [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "$1 requires a directory"
    PERL_PREFIX=$(cd "$2" && pwd); shift 2 ;;
  --python-prefix)
    [[ $# -ge 2 && -n $2 && $2 != --* ]] || die "$1 requires a directory"
    PYTHON_PREFIX=$(cd "$2" && pwd); shift 2 ;;
  --list-profiles|--list-loadables)
    [[ -z $INFO ]] || die "choose one reporting option"
    SELECT_ARGS+=("$1"); INFO="$1"; shift ;;
  --print-list|--show-config)
    [[ -z $INFO ]] || die "choose one reporting option"
    INFO="$1"; shift ;;
  --static) STATIC=1; shift ;;
  --no-strip) STRIP=0; shift ;;
  --clean) CLEAN=1; shift ;;
  --help|-h) usage; exit 0 ;;
  *) die "unknown argument $1 (see --help)" ;;
esac; done
SELECTION=$(python3 config/loadables.py select --root "$HERE" "${SELECT_ARGS[@]}") || exit $?
export SELECTION
if [[ -n $INFO ]]; then
  python3 - "$INFO" <<'PYINFO'
import json, os, sys
s = json.loads(os.environ['SELECTION'])
if sys.argv[1] == '--list-profiles':
    print('PROFILE    LEVEL  BUILTINS  PURPOSE')
    for p in s: print(f"{p['name']:<10} {p['level']:<6} {p['count']:<9} {p['description']}")
elif sys.argv[1] == '--list-loadables':
    for name, doc in s.items(): print(name+'|'+doc)
elif sys.argv[1] == '--print-list': print(s['list'], end='')
else: print(json.dumps(s, indent=2))
PYINFO
  exit 0
fi
NAMES_TEXT=$(python3 -c 'import json,os; print("\n".join(json.loads(os.environ["SELECTION"])["names"]))')
NAMES=(); [[ -z $NAMES_TEXT ]] || mapfile -t NAMES <<< "$NAMES_TEXT"
EXTRA_DIRS=()
for directory in ${EXTRA_LOADABLES:-}; do
  EXTRA_DIRS+=("$(cd "$directory" && pwd)")
done
LISTTAG=$(python3 -c 'import json,os; print(json.loads(os.environ["SELECTION"])["tag"])')
LIST_DESCRIPTION=$(python3 -c 'import json,os; print(json.loads(os.environ["SELECTION"])["base"])')
CC="${CC:-cc}"; JOBS="${JOBS:-$(nproc)}"
DL="$HERE/dl"; SRC="$HERE/build/bash-$BASH_SRC_VERSION"

# --- target and output naming ----------------------------------------------
TARGET=$("$CC" -dumpmachine 2>/dev/null) || die "cannot run CC=$CC"
HOSTM=$(cc -dumpmachine 2>/dev/null || echo "$TARGET")
CROSS=0; [[ "$TARGET" != "$HOSTM" || "${CONFIGURE_EXTRA:-}" == *--host=* ]] && CROSS=1
NAME="bash${LISTTAG:+-$LISTTAG}"; [[ $STATIC == 1 ]] && NAME="$NAME-static"
OUTDIR="$HERE/out"; [[ $CROSS == 1 ]] && OUTDIR="$HERE/out/$TARGET"
OUTBIN="$OUTDIR/$NAME"; LOG="$OUTBIN.log"; STAMPFILE="$OUTBIN.stamp"; MANIFEST="$OUTBIN.manifest.txt"
if [[ "$CC" == *-gcc ]]; then STRIPTOOL="${STRIPTOOL:-${CC%-gcc}-strip}"; else STRIPTOOL="${STRIPTOOL:-strip}"; fi

# Hardened by default; a consumer overrides CFLAGS/LDFLAGS_EXTRA wholesale.
CFLAGS="${CFLAGS:--O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2}"
LDFLAGS="-Wl,--build-id=none -Wl,-z,relro -Wl,-z,now ${LDFLAGS_EXTRA:-}"; [[ $STATIC == 1 ]] && LDFLAGS="-static $LDFLAGS"
# Packed relative relocations make the full dynamic shell 2 MB smaller and its
# start cheaper. An older loader does not know them (glibc before 2.36, musl
# before 1.2.4), so a small program with such relocations has to work first.
if [[ $STATIC == 0 ]] && packed=$(mktemp -d); then
  if "$CC" $LDFLAGS -Wl,--fatal-warnings -Wl,-z,pack-relative-relocs -x c - -o "$packed/probe" >/dev/null 2>&1 <<EOF
#include <stdlib.h>
#ifdef __GLIBC__
# if !__GLIBC_PREREQ (2, 36)
#  error
# endif
#elif $CROSS
# error
#endif
static int x[4];
static int *volatile p[] = { x, x + 1, x + 2, x + 3, x, x + 1, x + 2, x + 3 };
int
main (void)
{
  for (int i = 0; i < 8; i++)
    if (p[i] != x + i % 4) return 1;
  return 0;
}
EOF
  then
    if [[ $CROSS == 1 ]] || "$packed/probe" >/dev/null 2>&1; then LDFLAGS="$LDFLAGS -Wl,-z,pack-relative-relocs"; fi
  fi
  rm -rf "$packed"
fi
# Read login profiles when a noninteractive login is requested through argv[0].
CPPFLAGS="${CPPFLAGS:-} -DNON_INTERACTIVE_LOGIN_SHELLS"
[[ $STATIC == 0 ]] || CPPFLAGS="$CPPFLAGS -DBASHOS_STATIC=1"
COMMAND_DEPS=$DEPS_PREFIX
if [[ -z $COMMAND_DEPS ]]; then
  COMMAND_DEPS=$(CC="$CC" JOBS="$JOBS" ./build-deps.sh --for-builtins "${NAMES[@]}")
fi
if [[ -n $COMMAND_DEPS ]]; then
  [[ $COMMAND_DEPS != *[[:space:]]* ]] || die "--deps-prefix cannot contain whitespace"
  [[ -d $COMMAND_DEPS/include && -d $COMMAND_DEPS/lib ]] || die "dependency prefix needs include/ and lib/"
  CPPFLAGS="$CPPFLAGS -I$COMMAND_DEPS/include"
  LDFLAGS="$LDFLAGS -L$COMMAND_DEPS/lib"
fi
# jq and blkid are embedded in dynamic as well as static shells.
BUILTIN_LIBS=$(python3 config/stage-helpers.py --libs "$HERE" - "${NAMES[@]}")
LOCAL_LIBS=${LOCAL_LIBS:--lm}
for flag in $BUILTIN_LIBS; do
  case $flag in
    -ljq|-lonig|-lblkid|-lmagic)
      flag="$COMMAND_DEPS/lib/lib${flag#-l}.a"
      [[ -r $flag ]] || die "missing $flag; prepare the prefix with ./build-deps.sh"
      ;;
    -lcrypt)
      # crypto's crypt_r: musl has it in libc (its libcrypt.a is empty), so a
      # musl link stays as it was; glibc hosts need libxcrypt's -lcrypt.
      printf '#include <crypt.h>\nint main (void) { static struct crypt_data d; return !crypt_r ("a", "ab", &d); }\n' |
        $CC $CPPFLAGS $LDFLAGS -x c - -o /dev/null >/dev/null 2>&1 && continue
      ;;
  esac
  LOCAL_LIBS+=" $flag"
done
PERL_CONFIG=""
if [[ " ${NAMES[*]} " == *" bashperl "* ]]; then
  if [[ -z $PERL_PREFIX ]]; then
    [[ $CROSS == 0 ]] || die "cross bashperl builds need a prepared target --perl-prefix"
    CC="$CC" JOBS="$JOBS" ./build-perl.sh
    PERL_PREFIX="$HERE/out/perl/$TARGET"
  fi
  PERL_CONFIG=$(CC="$CC" python3 config/build-perl.py --prefix "$PERL_PREFIX" --flags) || exit $?
  LDFLAGS+=" $(python3 -c 'import json,sys; print(json.load(sys.stdin)["flags"]["ldflags"])' <<< "$PERL_CONFIG")"
  LOCAL_LIBS+=" $(python3 -c 'import json,sys; print(json.load(sys.stdin)["flags"]["libraries"])' <<< "$PERL_CONFIG")"
fi
export PERL_CONFIG
PYTHON_CONFIG=""
if [[ " ${NAMES[*]} " == *" bashpython "* ]]; then
  if [[ -z $PYTHON_PREFIX ]]; then
    [[ $CROSS == 0 ]] || die "cross bashpython builds need a prepared target --python-prefix"
    CC="$CC" JOBS="$JOBS" ./build-python.sh ${DEPS_PREFIX:+--deps-prefix "$DEPS_PREFIX"}
    PYTHON_PREFIX="$HERE/out/python/$TARGET"
  fi
  PYTHON_CONFIG=$(CC="$CC" python3 config/build-python.py --prefix "$PYTHON_PREFIX" --flags) || exit $?
  LDFLAGS+=" $(python3 -c 'import json,sys; print(json.load(sys.stdin)["flags"]["ldflags"])' <<< "$PYTHON_CONFIG")"
  LOCAL_LIBS+=" $(python3 -c 'import json,sys; print(json.load(sys.stdin)["flags"]["libraries"])' <<< "$PYTHON_CONFIG")"
fi
export PYTHON_CONFIG
# A cross configure cannot run test programs; these are the Linux answers.
CROSS_CACHE=(bash_cv_getcwd_malloc=yes bash_cv_job_control_missing=present
  bash_cv_sys_named_pipes=present bash_cv_func_sigsetjmp=present bash_cv_printf_a_format=yes
  bash_cv_ulimit_maxblocks=yes bash_cv_unusable_rtsigs=no bash_cv_wcwidth_broken=no
  bash_cv_dev_fd=standard bash_cv_dev_stdin=present
  ac_cv_func_strcoll_works=yes)
# Without HAVE_STRCOLL bash sorts glob results with a signed-char compare, so
# names with bytes >= 0x80 sorted before ASCII on musl targets (r84-a3-009);
# glibc and musl strcoll both work.
CFGX=(); if [[ $CROSS == 1 ]]; then CFGX=("${CROSS_CACHE[@]}"); [[ "${CONFIGURE_EXTRA:-}" == *--host=* ]] || CFGX+=("--host=$TARGET"); fi

# Stamp: a hash of every input, so an unchanged rebuild is a no-op.
GNU_REFERENCE=
if [[ $CROSS == 0 ]]; then
  GNU_REFERENCE=$(python3 config/gnu-reference.py)
fi
mkdir -p "$OUTDIR" "$DL" build
exec {BUILD_LOCK}> "$HERE/build/.lock"
flock "$BUILD_LOCK"
NOTICE_ARGS=(--bash-copying COPYING)
[[ -z $COMMAND_DEPS ]] || NOTICE_ARGS+=(--deps-prefix "$COMMAND_DEPS")
[[ -z $PERL_CONFIG ]] || NOTICE_ARGS+=(--perl-prefix "$PERL_PREFIX")
[[ -z $PYTHON_CONFIG ]] || NOTICE_ARGS+=(--python-prefix "$PYTHON_PREFIX")
STAMP=$( { echo "$BASH_SRC_SHA256 ${BASH_PATCHES[*]} $BASH_PATCHLEVEL static=$STATIC strip=$STRIP cc=$CC target=$TARGET cflags=$CFLAGS cppflags=$CPPFLAGS ldflags=$LDFLAGS local_libs=$LOCAL_LIBS extra=${CONFIGURE_EXTRA:-}";
           printf '%s\n' "$SELECTION" "$GNU_REFERENCE"; "$CC" --version;
           cat VERSION config/versions.sh config/helpers.json config/profiles.json config/loadables.py config/bash-loadables-optional.list config/stage-helpers.py config/build-cache.py config/relocate-build.py config/publish-binary.py config/notices.py config/vendored-files.json config/bash-loadables.h LICENSE docs/sol-sed-regex-LGPL-2.1.txt config/standalone-commands.list config/gen-longopts.py config/longopt-expand.inc config/longopts-extra config/gen-help-longopts.py config/help-longopts build.sh patches/*.patch;
           for _u in config/gnu-usage/*; do printf "%s\n" "$_u"; cat "$_u"; done;
           printf '%s\n' "$PERL_CONFIG";
           printf '%s\n' "$PYTHON_CONFIG";
           for prefix in "$COMMAND_DEPS" "$PERL_PREFIX" "$PYTHON_PREFIX"; do
             if [[ -n $prefix && -d $prefix/share/licenses ]]; then
               find "$prefix/share/licenses" -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum
             fi
           done;
           [[ -z $COMMAND_DEPS ]] || find "$COMMAND_DEPS/include" "$COMMAND_DEPS/lib" -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum;
           find -L loadables "${EXTRA_DIRS[@]}" -type f \( -name '*.c' -o -name '*.h' -o -name '*.data' -o -name '*.txt' \) -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum; } | sha256sum | cut -c1-64)
if [[ "$CLEAN" != 1 ]] && python3 config/build-cache.py "$OUTBIN" "$SRC" "$STAMP"; then
  say "up to date — $OUTBIN (pass --clean to force)"; build_authority; exit 0
fi
: > "$LOG"

# --- 1. bash source and its patch set, pinned by sha256 --------------------
# Every file here is checked against its pin, so a download that fails on
# the way — a host that will not answer today — is worth asking again for.
# ftp.gnu.org can stay unreachable for longer than the retries, and the pins
# make GNU's mirror redirector an equally trustworthy second source.
CURL_FETCH=(-fL --connect-timeout 30 --retry 3 --retry-delay 2 --retry-connrefused)
gnu_down=
fetch(){
  local mirror=${2/#https:\/\/ftp.gnu.org\/gnu\//https://ftpmirror.gnu.org/} rc=0
  if [[ "$mirror" == "$2" || -z $gnu_down ]]; then
    curl "${CURL_FETCH[@]}" -o "$1" "$2" && return || rc=$?
    [[ "$mirror" != "$2" ]] || return 1
    # Not to be reached (7, 28): do not wait for it again with each patch.
    [[ $rc != 7 && $rc != 28 ]] || gnu_down=1
  fi
  say "trying $mirror"; curl "${CURL_FETCH[@]}" -o "$1" "$mirror"
}
TARBALL="$DL/bash-$BASH_SRC_VERSION.tar.gz"
if [[ ! -f "$TARBALL" ]]; then
  if [[ -n "${BASH_TARBALL:-}" ]]; then cp "$BASH_TARBALL" "$TARBALL"
  else say "downloading $BASH_URL"; fetch "$TARBALL" "$BASH_URL"; fi
fi
echo "$BASH_SRC_SHA256  $TARBALL" | sha256sum -c - >/dev/null || die "bash tarball sha256 mismatch"
mkdir -p "$DL/patches"
for entry in "${BASH_PATCHES[@]}"; do
  pname=${entry%% *}; psha=${entry##* }; pfile="$DL/patches/$pname"
  [[ -f "$pfile" ]] || { say "downloading $pname"; fetch "$pfile" "$BASH_PATCH_URL/$pname"; }
  echo "$psha  $pfile" | sha256sum -c - >/dev/null || die "$pname sha256 mismatch"
done

# --- 2. fresh tree in a staging dir, swapped in at the end (atomic) --------
STAGE_PARENT=$(mktemp -d "$HERE/build/.stage.XXXXXX"); trap 'rm -rf "$STAGE_PARENT"' EXIT
# Keep configure's makefile templates. No command or header from the
# examples is an input, even when a catalog entry lacks a local source.
tar --exclude='*/examples/loadables/*.c' --exclude='*/examples/loadables/*.h' \
    -xzf "$TARBALL" -C "$STAGE_PARENT"
STAGE="$STAGE_PARENT/bash-$BASH_SRC_VERSION"; [[ -d "$STAGE" ]] || die "tarball did not unpack as expected"
cd "$STAGE"
for entry in "${BASH_PATCHES[@]}"; do
  pname=${entry%% *}
  patch -p0 -s < "$DL/patches/$pname" >>"$LOG" 2>&1 || die "$pname did not apply (see $LOG)"
done
pl=$(awk '$1=="#define" && $2=="PATCHLEVEL" {print $3}' patchlevel.h)
[[ "$pl" == "$BASH_PATCHLEVEL" ]] || die "patchlevel $pl after patching, expected $BASH_PATCHLEVEL"

# Shell repair applied after the pinned official set. waitchld() queues a
# SIGCHLD trap instead of running it in that frame. Non-POSIX wait_for runs
# the trap after waitchld returns and before it blocks again.
patch -p0 -s < "$HERE/patches/bash-sigchld-malloc.patch" >>"$LOG" 2>&1 \
  || die "bash-sigchld-malloc.patch did not apply (see $LOG)"
# A background simple command forks before it knows the command is a disk
# command, and that child is $!. The parent waits for exec after the
# process-group pipe is closed. enable -f uv.so records the compiled-in
# helper path, including when dlopen succeeds and the executable's uv_builtin
# interposes on the shared object.
patch -p0 -s < "$HERE/patches/async-exec-handshake.patch" >>"$LOG" 2>&1 \
  || die "async-exec-handshake.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/enable-static-uv.patch" >>"$LOG" 2>&1 \
  || die "enable-static-uv.patch did not apply (see $LOG)"
# The forked child of `builtin &` (or of a pipeline element) records which
# builtin it was made for, so env, nice and nohup can run their command in
# place, as the GNU tools exec it, and $! is the command.
patch -p0 -s < "$HERE/patches/builtin-sole-child.patch" >>"$LOG" 2>&1 \
  || die "builtin-sole-child.patch did not apply (see $LOG)"
# The /bin/<cmd> shim runs a builtin as a standalone program. While the
# shell variable BASHOS_SHIM_COMMAND=BUILTIN=NAME is set (never exported),
# diagnostics start "NAME: " with no script name or line number, so the
# shim needs no stderr capture; and the test builtin run as /bin/test or
# /bin/[ follows coreutils test (any-length integers, -l, [ --help). A builtin
# that stands in for an external command (config/standalone-commands.list)
# reports "NAME: message" everywhere, as the program would, while bash's own
# builtins keep "SCRIPT: line N: NAME: message".
patch -p0 -s < "$HERE/patches/shim-command-name.patch" >>"$LOG" 2>&1 \
  || die "shim-command-name.patch did not apply (see $LOG)"
# A background command's child releases the async exec handshake before a
# redirection opens a FIFO: that open waits for the other end, which the
# parent may open only after the handshake (cmd < fifo &  exec 9> fifo).
patch -p0 -s < "$HERE/patches/async-exec-fifo-release.patch" >>"$LOG" 2>&1 \
  || die "async-exec-fifo-release.patch did not apply (see $LOG)"
# It also releases the handshake before a command, process or function
# substitution runs in that child: bash expands a background command's words
# in the child so the shell goes on at once (cmd <(gen) &, cmd $(gen) &),
# and a forked substitution would otherwise hold the handshake until it ends.
patch -p0 -s < "$HERE/patches/async-exec-subst-release.patch" >>"$LOG" 2>&1 \
  || die "async-exec-subst-release.patch did not apply (see $LOG)"
# The handshake pipe sits above the fds a script names (F_DUPFD_CLOEXEC
# from 64), and a redirection in the child that replaces, closes or
# duplicates its fd releases it first, so no later release closes a user's
# fd that dup2 put on that number (cmd 4>log <<< "$(gen)" &).
patch -p0 -s < "$HERE/patches/async-exec-handshake-fd.patch" >>"$LOG" 2>&1 \
  || die "async-exec-handshake-fd.patch did not apply (see $LOG)"
# NAME --help for a builtin that stands in for a GNU program prints the
# program's synopsis line(s) (config/gnu-usage/) and then the builtin's own
# help text, as the program's --help reads.
patch -p0 -s < "$HERE/patches/gnu-help.patch" >>"$LOG" 2>&1 \
  || die "gnu-help.patch did not apply (see $LOG)"
# A command script (BASHOS_SHIM_COMMAND set) reports a failed write to
# standard output as "NAME: write error: REASON" and exits non-zero, as
# the program it stands in for would.
patch -p0 -s < "$HERE/patches/script-write-status.patch" >>"$LOG" 2>&1 \
  || die "script-write-status.patch did not apply (see $LOG)"
# Posix mode with xpg_echo (dash, and /bin/sh in bashy.box) takes echo -n
# as dash does (round 66 batch 14).
patch -p0 -s < "$HERE/patches/dash-echo.patch" >>"$LOG" 2>&1 \
  || die "dash-echo.patch did not apply (see $LOG)"
# Bash started as sh or -sh is bashy.box's /bin/sh and acts like dash
# (round 66 batch 14); run as bash it is unchanged.
patch -p0 -s < "$HERE/patches/sh-dash-mode.patch" >>"$LOG" 2>&1 \
  || die "sh-dash-mode.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/interactive-utility-jobs.patch" >>"$LOG" 2>&1 \
  || die "interactive-utility-jobs.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/wait-completed-jobs.patch" >>"$LOG" 2>&1 \
  || die "wait-completed-jobs.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/missing-script-interpreter.patch" >>"$LOG" 2>&1 \
  || die "missing-script-interpreter.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/interactive-startup.patch" >>"$LOG" 2>&1 \
  || die "interactive-startup.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/export-tz.patch" >>"$LOG" 2>&1 \
  || die "export-tz.patch did not apply (see $LOG)"
# Remember the order of the environment this process was started with.
# env and printenv, when run as the standalone command, put that order
# back before printing or passing it on.
patch -p0 -s < "$HERE/patches/initial-env-order.patch" >>"$LOG" 2>&1 \
  || die "initial-env-order.patch did not apply (see $LOG)"
# SIGQUIT as an exec would leave it (r76-a3-006): a non-interactive sh or
# dash does not ignore it itself, as dash does not, and the builtin the /bin
# shim runs in place of a program drops the shell's own ignore. Signals
# ignored on entry stay ignored; interactive shells are unchanged.
patch -p0 -s < "$HERE/patches/exec-signals.patch" >>"$LOG" 2>&1 \
  || die "exec-signals.patch did not apply (see $LOG)"
# A builtin that stands in for a program (head, sort, cat, ...) follows
# PATH in bash as in sh (r77-a3-007): a wrapper or stub earlier in PATH
# runs instead, and where the image links NAME to its shim a PATH without
# it is "command not found". PATH leading to /bin, /usr/bin, /sbin or
# /usr/sbin NAME runs the builtin in-process; so does a PATH that finds
# nothing on a system with no image shim for NAME. type, command -v and
# hash report the same choice.
patch -p0 -s < "$HERE/patches/utility-path-lookup.patch" >>"$LOG" 2>&1 \
  || die "utility-path-lookup.patch did not apply (see $LOG)"
# The child forked to run a utility builtin in the background ("sleep 5 &"
# in a script) or as a pipeline element ("sleep 5 | tail -n1") shows the
# command's own line to ps, pgrep -f, pkill -f and pidof, and the
# environment an exec would pass it to /proc/PID/environ and ps e, through
# bashproctitle when it is compiled in (r77-a3-003, r78-a3-004, r79-a3-005).
patch -p0 -s < "$HERE/patches/async-utility-proctitle.patch" >>"$LOG" 2>&1 \
  || die "async-utility-proctitle.patch did not apply (see $LOG)"
# exec -a NAME on a "#!" bash script (the image's /bin shim for a builtin)
# hands NAME to that script's shell, whose bashproctitle then shows NAME as
# argv[0], as for an exec'd program; the kernel itself drops it (r80-a3-008).
patch -p0 -s < "$HERE/patches/exec-argv0-title.patch" >>"$LOG" 2>&1 \
  || die "exec-argv0-title.patch did not apply (see $LOG)"
# A shell started to run the image's /bin shim or a /bash-os or /bash
# wrapper does not print "shell-init: error retrieving current directory"
# when its directory was removed, as the program it stands in for would not
# (r91-a3-003); pwd and cd still report the error.
patch -p0 -s < "$HERE/patches/shell-init-cwd.patch" >>"$LOG" 2>&1 \
  || die "shell-init-cwd.patch did not apply (see $LOG)"
# printf's leading-quote argument ("'c") is the byte in a single-byte
# locale (C, POSIX), not musl's U+DF80..U+DFFF code for bytes 0x80..0xFF
# (r94-a1-003); UTF-8 locales keep the code point.
patch -p0 -s < "$HERE/patches/printf-quote-byte.patch" >>"$LOG" 2>&1 \
  || die "printf-quote-byte.patch did not apply (see $LOG)"
# Reject literal precisions above INT_MAX before calling musl's printf.
if [[ $TARGET == *-musl* ]]; then
  patch -p0 -s < "$HERE/patches/printf-precision.patch" >>"$LOG" 2>&1 \
    || die "printf-precision.patch did not apply (see $LOG)"
fi
# $"..." looks the string up in TEXTDOMAIN's catalog under TEXTDOMAINDIR
# through the bashgettext builtin when it is compiled in, as GNU gettext
# finds it, LANGUAGE included (r97-a5-004). The shell is configured with
# --disable-nls and musl's dgettext ignores LANGUAGE, so neither could.
# Without the builtin $"..." is unchanged.
patch -p0 -s < "$HERE/patches/gettext-catalog.patch" >>"$LOG" 2>&1 \
  || die "gettext-catalog.patch did not apply (see $LOG)"
# A cross build has no system termcap library, so readline links Bash's
# own lib/termcap, which reads only $TERMCAP and /etc/termcap. It also
# reads the compiled terminfo database now, so long input lines wrap on a
# capable terminal as they do with ncurses, and C-l clears the screen;
# TERM=dumb and entries without cursor-up still scroll sideways
# (r97-a2-001).
patch -p0 -s < "$HERE/patches/terminfo-termcap.patch" >>"$LOG" 2>&1 \
  || die "terminfo-termcap.patch did not apply (see $LOG)"
# A trapped signal sent to the shell (trap ... USR1, HUP, ALRM) while a
# builtin that stands in for a program (sort, tr, tail, xargs, ...) waits
# in read(2) does not fail it with "Interrupted system call" or cut its
# input short: the program is a separate process that never sees the
# signal (r99-a3-006). The trap runs once the builtin is done; SIGINT,
# SIGQUIT and SIGTERM still interrupt it.
patch -p0 -s < "$HERE/patches/builtin-trap-restart.patch" >>"$LOG" 2>&1 \
  || die "builtin-trap-restart.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/env-command-context.patch" >>"$LOG" 2>&1 \
  || die "env-command-context.patch did not apply (see $LOG)"
# [[ string =~ re ]] uses the GNU regex engine outside glibc, as grep and sed
# do: musl's matcher rejects [[.a.]] and [[=e=]] (r134-a2-026).
patch -p0 -s < "$HERE/patches/regex-match-gnu.patch" >>"$LOG" 2>&1 \
  || die "regex-match-gnu.patch did not apply (see $LOG)"
# Under ulimit -f, -t, -v or -d a builtin that stands in for a program runs in
# its own process: the limit then ends the command, not the shell.
patch -p0 -s < "$HERE/patches/utility-limits.patch" >>"$LOG" 2>&1 \
  || die "utility-limits.patch did not apply (see $LOG)"
patch -p0 -s < "$HERE/patches/locale-warning.patch" >>"$LOG" 2>&1 \
  || die "locale-warning.patch did not apply (see $LOG)"
# Started as sh, the shell follows Debian's dash in more places: its grammar
# and syntax errors, the place getopts keeps for each function, kill, wait,
# jobs, test, umask, cd and the other builtins, exit statuses, redirections,
# expansions and what sh takes from and passes to the environment (r134-a1).
patch -p0 -s < "$HERE/patches/sh-dash-scripts.patch" >>"$LOG" 2>&1 \
  || die "sh-dash-scripts.patch did not apply (see $LOG)"
# As sh: an error in a $( ) of several lines names its line in the script, an
# unfinished text given to eval or . counts its last line end, a failed exec
# ends an interactive shell, sh -i works without TERM, and the lines of eval's
# text are counted from 1. In either mode
# getopts stays inside the arguments when they change between calls.
patch -p0 -s < "$HERE/patches/sh-script-lines.patch" >>"$LOG" 2>&1 \
  || die "sh-script-lines.patch did not apply (see $LOG)"
# Shell compatibility fixes apply after the startup and dash-mode patches.
for fix in hash-utilities sh-input-and-errors sh-background-input sh-assignment-trace \
           utility-signal-context utility-exported-locale subshell-utility-interrupt; do
  patch -p0 -s < "$HERE/patches/$fix.patch" >>"$LOG" 2>&1 \
    || die "$fix.patch did not apply (see $LOG)"
done
# A builtin that stands in for a program block buffers stdout when it is not
# a terminal, as the program does. The buffer is written when the builtin
# ends and before a fork, and lost when a signal ends it.
patch -p0 -s < "$HERE/patches/utility-stdout-buffer.patch" >>"$LOG" 2>&1 \
  || die "utility-stdout-buffer.patch did not apply (see $LOG)"
# SIGQUIT and a closed pipe end sleep, cat and a few more built-in tools that
# stand in for programs, not the script that runs them: they stop as after an
# error and close what they had open.
patch -p0 -s < "$HERE/patches/utility-signal.patch" >>"$LOG" 2>&1 \
  || die "utility-signal.patch did not apply (see $LOG)"
# A built-in tool, and each program that it starts, has the variables as they
# are now, and not those that the shell was started with.
patch -p0 -s < "$HERE/patches/utility-environment.patch" >>"$LOG" 2>&1 \
  || die "utility-environment.patch did not apply (see $LOG)"
# For a restricted shell (rbash, -r, set -r) only bash's own builtins are there:
# a program runs when PATH leads to it, and not since it is built in.
patch -p0 -s < "$HERE/patches/restricted-shell.patch" >>"$LOG" 2>&1 \
  || die "restricted-shell.patch did not apply (see $LOG)"
# ". gettext.sh" reads a text in the shell where PATH has no such file.
patch -p0 -s < "$HERE/patches/gettext-sh.patch" >>"$LOG" 2>&1 \
  || die "gettext-sh.patch did not apply (see $LOG)"
# A coreutils program that could not write its message to standard error fails.
patch -p0 -s < "$HERE/patches/utility-stderr-status.patch" >>"$LOG" 2>&1 \
  || die "utility-stderr-status.patch did not apply (see $LOG)"
# Use the same C locale diagnostics on musl and glibc builds.
if [[ $TARGET == *-musl* ]]; then
  patch -p0 -s < "$HERE/patches/musl-diagnostics.patch" >>"$LOG" 2>&1 \
    || die "musl-diagnostics.patch did not apply (see $LOG)"
fi
# A command that is given two variables (A=1 B=2 command) can hold the values of
# both: getenv had one place for all of them and freed the value before.
patch -p0 -s < "$HERE/patches/getenv-values.patch" >>"$LOG" 2>&1 \
  || die "getenv-values.patch did not apply (see $LOG)"
# A command in a process of its own dies of SIGPIPE and SIGQUIT, as a program;
# a script without "#!" stays in the shell that started it; sh has Debian's
# limit for functions that call themselves.
# `help tr' says tr and not bashtr; bashkmod, a command of its own beside kmod,
# has its own --help.
for fix in utility-signal-status script-keeps-shell dash-function-depth help-own-names dash-redirection-words; do
  patch -p0 -s < "$HERE/patches/$fix.patch" >>"$LOG" 2>&1 \
    || die "$fix.patch did not apply (see $LOG)"
done
python3 - "$HERE/config/gnu-usage" > bashos-gnu-usage.h <<'PYUSAGE' || die "gnu-usage table failed"
import json, os, sys
d = sys.argv[1]
print('/* generated by bash-os build.sh from config/gnu-usage/ */')
print('static const struct { const char *name; const char *text; } bashos_gnu_usage_table[] = {')
for n in sorted(os.listdir(d)):
    t = open(os.path.join(d, n), encoding='utf-8').read()
    print('  { ' + json.dumps(n) + ', ' + json.dumps(t, ensure_ascii=False) + ' },')
print('  { 0, 0 }\n};')
PYUSAGE
# Long options the builtins' own help leaves out (r134-a5-051).
python3 "$HERE/config/gen-help-longopts.py" "$HERE" >> bashos-gnu-usage.h || die "help option table failed"
# Unambiguous long-option prefixes for the standalone builtins (G269).
cat "$HERE/config/longopt-expand.inc" >> bashos-gnu-usage.h || die "long-option expansion failed"

# --- 3. stage the loadable sources + helper headers ------------------------
say "staging loadables"
# The adapter and flattened headers live beside the builtins. Select command
# sources directly from the repository or the explicit override directories.
cp "$HERE/config/bash-loadables.h" builtins/loadables.h
shopt -s nullglob
# With its folders: common/NAME/ has the parts of one command, "NAME/x.h" to it.
cp -R "$HERE"/loadables/common/* builtins/
python3 "$HERE/config/stage-helpers.py" --stage "$HERE" "$STAGE" "${NAMES[@]}" >>"$LOG" 2>&1 || die "helper staging failed (see $LOG)"
for d in "${EXTRA_DIRS[@]}"; do
  for f in "$d"/*.h; do cp "$f" builtins/; done
done
shopt -u nullglob

# --- 4. the injected set: into builtins/ with include fixups + un-static ----
say "injecting ${#NAMES[@]} loadables ($NAME, $TARGET)"
staged_objects=()
for n in "${NAMES[@]}"; do
  # Bash already uses builtins/getopt.c for getopts and shell flags.
  stem=$n
  if [[ $n == getopt ]]; then stem=bos_getopt; fi
  staged_objects+=("$stem.o")
  src="$HERE/loadables/$n.c"
  for d in "${EXTRA_DIRS[@]}"; do
    if [[ -f "$d/$n.c" ]]; then src="$d/$n.c"; fi
  done
  [[ -f "$src" ]] || die "no source for '$n' — provide loadables/$n.c or EXTRA_LOADABLES"
  sed -e 's|#include "builtins.h"|#include "../builtins.h"|' \
      -e 's|#include "shell.h"|#include "../shell.h"|' \
      -e 's|#include "bashansi.h"|#include "../bashansi.h"|' \
      -e 's|#include "arrayfunc.h"|#include "../arrayfunc.h"|' \
      -e 's|#include "array.h"|#include "../array.h"|' \
      -e "s|^static \\(int ${n//[-.+]/_}_builtin\\)|\\1|" \
      -e "s|^static \\(char \\*${n//[-.+]/_}_doc\\)|\\1|" \
      "$src" > "builtins/$stem.c"
done

# --- 5. OFILES in builtins/Makefile.in -------------------------------------
python3 - "${staged_objects[@]}" <<'PY'
import os, json, sys
from pathlib import Path
p = Path("builtins/Makefile.in"); s = p.read_text()
old = "OFILES = builtins.o \\\n"
assert s.count(old) == 1, "OFILES anchor not found"
objects = sys.argv[1:]
objects += Path('builtins/.helper-objs').read_text().split()
p.write_text(s.replace(old, "OFILES = builtins.o " + ''.join(obj+' ' for obj in objects) + old[-2:], 1))
if objects:
    with p.open('a') as output:
        output.write('\n# Recompile injected objects when their staged headers change.\n'
                     + ' '.join(objects) + ': $(wildcard *.h */*.h *.data)\n')
    with p.open('a') as output:
        output.write('\n# The code most commands share is compiled once (loadables/common/runtime.h).\n'
                     + ' '.join(objects) + ': CPPFLAGS += -DBASHOS_RUNTIME\n')
    with Path('Makefile.in').open('a') as output:
        output.write('\n# Descend into builtins for changes outside Bash\'s stock source list.\n'
                     '$(BUILTINS_LIBRARY): $(wildcard $(DEFDIR)/*.c $(DEFDIR)/*.h $(DEFDIR)/*/*.h $(DEFDIR)/*.data)\n')
if os.environ.get('PERL_CONFIG'):
    flags = json.loads(os.environ['PERL_CONFIG'])['flags']['cppflags']
    with p.open('a') as output:
        output.write('\n_perl_engine.o: CPPFLAGS += '+flags+'\n')
if os.environ.get('PYTHON_CONFIG'):
    python = json.loads(os.environ['PYTHON_CONFIG'])['flags']
    with p.open('a') as output:
        output.write('\n_python_engine.o: CPPFLAGS += '+python['cppflags']+'\n')
        output.write('bashpython.o: CPPFLAGS += -DBASHOS_PYTHON_HOME=\\"'+python['home']+'\\"\n')
PY

# --- 6. configure ----------------------------------------------------------
say "configure"
printf '\n%s\n#define BASHOS_VERSION "%s"\n' "$GNU_REFERENCE" "$BASHOS_VERSION" >> config-bot.h
./configure --disable-nls --without-bash-malloc ${CONFIGURE_EXTRA:-} "${CFGX[@]}" \
    CC="$CC" CFLAGS="$CFLAGS" CPPFLAGS="$CPPFLAGS" LDFLAGS="$LDFLAGS" LOCAL_LIBS="$LOCAL_LIBS" \
    >>"$LOG" 2>&1 || { tail -30 "$LOG"; die "configure failed (see $LOG)"; }
echo "$BASH_BUILD_NUMBER" > .build      # pin the build counter

# --- 7. mkbuiltins, then splice our builtins into the generated table ------
say "mkbuiltins"
make -C builtins builtins.c >>"$LOG" 2>&1 || { tail -30 "$LOG"; die "mkbuiltins failed"; }
{
  echo "/* bash-os loadables injected */"
  for n in "${NAMES[@]}"; do n=${n//[-.+]/_}; echo "extern int ${n}_builtin (WORD_LIST *);"; echo "extern char * const ${n}_doc[];"; done
} >> builtins/builtext.h
BASHOS_HERE="$HERE" python3 - <<'PYTABLE'
import json, os, re, subprocess, sys
from pathlib import Path
entries = json.loads(os.environ['SELECTION'])['entries']
# The loadables that stand in for an external command and report errors as
# it does ("rm: ...", see config/standalone-commands.list and
# patches/shim-command-name.patch). Every listed name is a catalog loadable.
here = Path(os.environ['BASHOS_HERE'])
def list_names(path):
    found = []
    for number, line in enumerate(path.read_text().split('\n'), 1):
        line = line.strip()
        if line and not line.startswith('#'):
            name = line.partition('|')[0].strip()
            assert re.fullmatch(r'(?:mklost\+found|[a-z_][a-z0-9_]*(?:(?:[-.]|\+\+)[a-z0-9_]+)*)', name), f'{path}:{number}: invalid name {name!r}'
            found.append(name)
    return found
catalog = set(list_names(here/'config/bash-loadables.list')) | set(list_names(here/'config/bash-loadables-optional.list'))
standalone = list_names(here/'config/standalone-commands.list')
unknown = sorted(set(standalone) - catalog)
assert not unknown, 'config/standalone-commands.list names non-catalog loadables: ' + ' '.join(unknown)
assert len(set(standalone)) == len(standalone), 'config/standalone-commands.list has duplicates'
# Keep the option lookup in the same order as bashos_standalone_index.
selected = sorted(set(standalone) & set(entries))
with open('bashos-longopts.h', 'w') as out:
    subprocess.run([sys.executable, here/'config/gen-longopts.py', here, *selected], stdout=out, check=True)
p = Path('builtins/builtins.c'); text = p.read_text()
anchor = '  { (char *)0x0,'
assert text.count(anchor) == 1, 'builtin table anchor not found'
# Bash has a row without a function for each reserved word that `help` explains.
# A command of that name (time) gets this row, which keeps the word's help.
words = set()
for n in entries:
    row = '{ '+json.dumps(n)+', (sh_builtin_func_t *)0x0,'
    if row in text:
        words.add(n)
        text = text.replace(row, '{ '+json.dumps(n)+', '+n+'_builtin,')
# ssh-keygen is ssh_keygen_builtin and ssh_keygen_doc in C; rename.ul is rename_ul_builtin.
rows = ''.join('  { '+json.dumps(n)+', '+re.sub('[-.+]', '_', n)+'_builtin, BUILTIN_ENABLED | STATIC_BUILTIN, '+re.sub('[-.+]', '_', n)+'_doc, '
               +json.dumps(doc, ensure_ascii=False)+', 0 },\n' for n, doc in entries.items() if n not in words)
names = ''.join('  '+json.dumps(n)+',\n' for n in entries)
# pkg load may replace these with a package build, never Bash's own builtins.
p.write_text(text.replace(anchor, rows+anchor)
             + '\n/* bash-os loadables compiled into this shell */\n'
             + 'const char *const bashos_injected_builtins[] = {\n' + names + '  (const char *)0\n};\n'
             + '\n/* the ones that stand in for an external command (config/standalone-commands.list) */\n'
             + 'const char *const bashos_standalone_builtins[] = {\n'
             + ''.join('  '+json.dumps(n)+',\n' for n in selected)
             + '  (const char *)0\n};\n')
PYTABLE

# --- 8. build --------------------------------------------------------------
say "make -j$JOBS"
make -j"$JOBS" >>"$LOG" 2>&1 || { grep -nE 'error|Error' "$LOG" | tail -30; die "make failed (see $LOG)"; }
[[ -f bash ]] || die "no bash binary"

# --- 9. output + manifest --------------------------------------------------
STRIP_ARGS=(); [[ $STRIP != 1 ]] || STRIP_ARGS=("$STRIPTOOL")
if [[ -z ${OBJCOPY:-} ]]; then
  OBJCOPY=objcopy
  [[ $STRIPTOOL != *strip ]] || OBJCOPY=${STRIPTOOL%strip}objcopy
fi
python3 "$HERE/config/publish-binary.py" --notices "$OBJCOPY" "${NOTICE_ARGS[@]}" bash "$OUTBIN" "${STRIP_ARGS[@]}"
{
  echo "# bash-os manifest  $(date -u +%FT%TZ)"
  echo "bash-os $BASHOS_VERSION"
  echo "bash $BASH_SRC_VERSION patchlevel $BASH_PATCHLEVEL  target=$TARGET static=$STATIC stripped=$STRIP"
  echo "cc=$($CC --version | head -1)"
  echo "cflags=$CFLAGS"
  echo "selection=$LIST_DESCRIPTION"
  echo "injected builtins (${#NAMES[@]}): ${NAMES[*]}"
  ( cd "$OUTDIR" && sha256sum "$NAME" "$NAME.manifest.notices.txt" && wc -c "$NAME" )
} | tee "$MANIFEST"
python3 - "$OUTBIN" "$TARGET" "$STATIC" "$STRIP" "$BASHOS_VERSION" <<'PYMANIFEST'
import hashlib, json, os, sys
from pathlib import Path
p = Path(sys.argv[1]); selection = json.loads(os.environ['SELECTION'])
notices = p.with_name(p.name + '.manifest.notices.txt')
selection.update(notices_sha256=hashlib.sha256(notices.read_bytes()).hexdigest(),
                 bashos_version=sys.argv[5], target=sys.argv[2], static=sys.argv[3]=='1', stripped=sys.argv[4]=='1',
                 binary_sha256=hashlib.sha256(p.read_bytes()).hexdigest(), bytes=p.stat().st_size)
if os.environ.get('PERL_CONFIG'):
    selection['perl'] = json.loads(os.environ['PERL_CONFIG'])
if os.environ.get('PYTHON_CONFIG'):
    selection['python'] = json.loads(os.environ['PYTHON_CONFIG'])
p.with_name(p.name+'.loadables.list').write_text(selection['list'])
p.with_name(p.name+'.manifest.json').write_text(json.dumps(selection, indent=2)+'\n')
PYMANIFEST
# --- 10. swap the finished tree into place under the build lock ------------
python3 "$HERE/config/relocate-build.py" "$STAGE" "$SRC"
echo "$STAMP" > "$STAGE/.bash-os-stamp"
cd "$HERE"; rm -rf "$SRC.old"; [[ -d "$SRC" ]] && mv "$SRC" "$SRC.old"; mv "$STAGE" "$SRC"; rm -rf "$SRC.old"
echo "$STAMP" > "$STAMPFILE"
say "done: ${OUTBIN#$HERE/}  ($(wc -c < "$OUTBIN") bytes, ${#NAMES[@]} injected builtins)"
build_authority
