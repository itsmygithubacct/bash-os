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
# A closed standard descriptor is held with /dev/null while sed runs, so
# a w or R file cannot take its number: sed's stdout never lands in a w
# file, and stdin is never read from one (review finding P1).
printf 'x\ny\n' > rf
check 'p;w with stdout closed keeps the w file' 4 "$closed" \
  'sed "p;w wout" f >&-; r=$?; [[ $(< wout) == $'"'"'a\nb'"'"' ]] || echo "wout: $(< wout)" >&2; exit $r'
# GNU sed 4.9 itself writes its -u stdout into the w file here (fd 1);
# the builtin keeps the w file clean, as GNU does without -u.
check '-u p;w with stdout closed keeps the w file' 4 "$closed" \
  'sed -u "p;w wout" f >&-; r=$?; [[ $(< wout) == $'"'"'a\nb'"'"' ]] || echo "wout: $(< wout)" >&2; exit $r'
check 'the shell gets fd 1 back closed' 4 "$closed" \
  'exec >&-; sed "w wout" f; r=$?; [[ -e /dev/fd/1 ]] && echo "fd 1 left open" >&2; [[ $(< wout) == $'"'"'a\nb'"'"' ]] || echo "wout: $(< wout)" >&2; exit $r'
check 'R FILE with stdout closed' 4 "$closed" 'sed "R rf" f >&-'
check 'stdin closed is a read error' 4 'sed: read error on stdin: Bad file descriptor' 'sed p <&-'
check 'w FILE with stdin closed' 4 'sed: read error on stdin: Bad file descriptor' \
  'sed "w wout" <&-; r=$?; [[ -e wout && ! -s wout ]] || echo "wout not empty" >&2; exit $r'
check 'w FILE with stderr closed' 0 '' \
  '[[ $(sed "w wout" f 2>&-) == $'"'"'a\nb'"'"' && $(< wout) == $'"'"'a\nb'"'"' ]] || echo bad >&2'
# P3: --version / --help report their stdout failure.
check 'sed --version > /dev/full' 4 "$full" 'sed --version > /dev/full'
check 'sed --version >&-' 4 "$closed" 'sed --version >&-'
check 'sed --help >&-' 4 "$closed" 'sed --help >&-'
check 'closed -f - adds an empty script' 0 '' 'sed -f - f <&- > out && [[ $(< out) == $(< f) ]]'
check 'closed -f - preserves other expressions' 0 '' 'sed -ne p -f - f <&- > out && [[ $(< out) == $(< f) ]]'
check 'closed -f - followed by closed data input' 4 'sed: read error on stdin: Bad file descriptor' 'sed -f - <&-'
check 'small write to regular side file finishes before final flush' 4 "$full" \
  'sed "w side" f > /dev/full; r=$?; [[ $(< side) == $(< f) ]] || echo "incomplete side file" >&2; exit $r'
echo "r99-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
