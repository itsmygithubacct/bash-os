#!/bin/bash
# r99-a3-003: split accepted more than one of -l, -b, -C, -n and took the
# last. As GNU split, a second split mode (or a repeated one) is now
# "cannot split in more than one way", status 1, before any file is made;
# a repeated obsolete -N still replaces the earlier one.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a3-003.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t split) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no split builtin'; exit 0
fi
cd "$d" || exit 1
printf '%s\n' 1 2 3 4 5 6 > f
msg=$'split: cannot split in more than one way\nTry \'split --help\' for more information.'
# check LABEL WANT-RC WANT-STDERR WANT-FILES ARGS...
check() {
  local label=$1 want_rc=$2 want_err=$3 want_files=$4 rc files; shift 4
  rm -f x*
  "$bash" --noprofile --norc -c 'PATH=; split "$@"' sh "$@" 2> e; rc=$?
  files=$(echo x*); [[ $files == 'x*' ]] && files=
  if [[ $rc == "$want_rc" && $(< e) == "$want_err" && $files == "$want_files" ]]; then
    ok "$label"
  else
    no "$label: rc=$rc err='$(< e)' files='$files'"
  fi
}
check '-l with -n' 1 "$msg" '' -l 1 -n 2 f
check '-b with -l' 1 "$msg" '' -b 2 -l 1 f
check '-n with -C' 1 "$msg" '' -n 2 -C 3 f
check '-b with -C' 1 "$msg" '' -b 4 -C 4 f
check 'repeated -l' 1 "$msg" '' -l 2 -l 3 f
check 'long options' 1 "$msg" '' --lines=2 --bytes=3 f
check 'clustered -l1 -n2' 1 "$msg" '' -l1 -n2 f
check 'checked before the value' 1 "$msg" '' -l 1 -n bogus f
check '-l after obsolete -N' 1 "$msg" '' -3 -l 2 f
check 'repeated -N takes the last' 0 '' 'xaa xab' -5 -3 f
check 'single mode works' 0 '' 'xaa xab' -l 3 f
echo "r99-a3-003: $pass passed, $fail failed"
(( fail == 0 ))
