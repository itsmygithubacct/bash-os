#!/bin/bash
# r99-a3-004: sed exited 4 without a word when the last flush of its
# standard output failed (/dev/full, a closed descriptor), and q reported
# EIO instead of the device's error. As GNU sed it now says
# "couldn't flush stdout: ERR", or "couldn't close stdout: Bad file
# descriptor" for a closed stdout, with status 4.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a3-004.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t sed) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no sed builtin'; exit 0
fi
[[ -w /dev/full ]] || { echo 'SKIP: no /dev/full'; exit 0; }
cd "$d" || exit 1
printf 'a\nb\n' > f
full="sed: couldn't flush stdout: No space left on device"
closed="sed: couldn't close stdout: Bad file descriptor"
# check LABEL WANT-RC WANT-STDERR SCRIPT
check() {
  local label=$1 want_rc=$2 want_err=$3 rc
  "$bash" --noprofile --norc -c "PATH=; $4" sh 2> e; rc=$?
  if [[ $rc == "$want_rc" && $(< e) == "$want_err" ]]; then ok "$label"; else no "$label: rc=$rc err='$(< e)'"; fi
}
check 'sed p f > /dev/full' 4 "$full" 'sed p f > /dev/full'
check 'sed -s p f > /dev/full' 4 "$full" 'sed -s p f > /dev/full'
check 'sed q f > /dev/full' 4 "$full" 'sed q f > /dev/full'
check 'sed a TEXT f > /dev/full' 4 "$full" 'sed "a x" f > /dev/full'
check 'pipe input > /dev/full' 4 "$full" 'sed p < f > /dev/full'
check 'sed -n p f >&-' 4 "$closed" 'sed -n p f >&-'
check 'no output, stdout closed' 4 "$closed" 'sed -n 5p f >&-'
check 'no output to /dev/full' 0 '' 'sed -n 5p f > /dev/full'
check 'reported once' 4 "$full" 'sed -n p f f > /dev/full'
check 'ordinary output unaffected' 0 '' 'sed p f > out && [[ $(< out) == $'"'"'a\na\nb\nb'"'"' ]]'
echo "r99-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
