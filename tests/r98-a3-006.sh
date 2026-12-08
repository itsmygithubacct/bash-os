#!/bin/bash
# r98-a3-006: xargs -n and -L run a command as soon as its batch is
# complete. They read one argument past a full batch before running it, so
# on a slow pipe the first command waited for the next line or EOF
# (`tail -f queue | xargs -n1 handler` lagged one item behind). Only a batch
# that -s fills still waits for the argument that does not fit. After a
# fatal child, a seekable stdin is left at the first unread byte and its
# buffer dropped, so a later redirection never reads stale bytes.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a3-006.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
SH() { "$bash" --noprofile --norc -c "PATH=; $1" sh "${@:2}"; }
if ! "$bash" --noprofile --norc -c '[[ $(type -t xargs) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no xargs builtin'; exit 0
fi
cd "$d" || exit 1

# FIRST-INPUT xargs ARGS...: FIRST-INPUT is written at once, then the pipe
# stays open 2 s before "late" follows. Prints the first output line and
# whether it came within 1 s.
first() {
  local input=$1; shift
  { printf "$input"; sleep 2; printf 'late\n'; } | SH 'xargs "$@" echo' "$@" |
    { SECONDS=0; IFS= read -r l; printf '%s|%s' "$l" $(( SECONDS < 1 )); cat > /dev/null; }
}
expect() {   # LABEL WANT INPUT ARGS...
  local label=$1 want=$2 got; shift 2
  got=$(first "$@")
  [[ $got == "$want|1" ]] && ok "$label" || no "$label: got '$got', want '$want' within 1 s"
}
expect 'xargs -n1 runs the first item at once' abc 'abc\n' -n1
expect 'xargs -L1 runs the first line at once' 'a b' 'a b\n' -L1
expect 'xargs -n2 runs a full pair at once' 'a b' 'a b c' -n2
expect 'xargs -L2 runs two complete lines at once' 'a b c' 'a\n\nb c\n' -L2
expect 'xargs -0 -n1 runs the first record at once' 'x y' 'x y\0' -0 -n1
expect 'xargs -d, -L1 runs the first record at once' 'x' 'x,' -d, -L1
expect 'xargs -n1 -P2 starts the first item at once' abc 'abc\n' -n1 -P2
expect 'xargs -n1 -E runs the item before the end string' abc 'abc\nSTOP\n' -n1 -E STOP

# A trailing blank continues the logical line: -L1 still waits for it.
got=$({ printf 'a \n'; sleep 1; printf 'b\n'; } | SH 'xargs -L1 echo')
[[ $got == 'a b' ]] && ok 'xargs -L1 joins a line ending in a blank' || no "trailing blank: '$got'"

# Batches are unchanged for complete input.
[[ $(printf 'a b c d e\n' | SH 'xargs -n2 echo' | tr '\n' '|') == 'a b|c d|e|' ]] \
  && ok 'xargs -n2 batches' || no 'xargs -n2 batches'
[[ $(printf 'a b\nc \nd\ne\n' | SH 'xargs -L1 echo' | tr '\n' '|') == 'a b|c d|e|' ]] \
  && ok 'xargs -L1 logical lines' || no 'xargs -L1 logical lines'
[[ $(printf 'one two three four\n' | SH 'xargs -s 18 echo' | tr '\n' '|') == 'one two|three four|' ]] \
  && ok 'xargs -s batches still fill to the size limit' || no 'xargs -s batches'

# A fatal child stops at once: the same file continues after the item it
# was given, and a different redirection sees only its own file.
printf 'first\nsecond\nthird\n' > f
echo other > g
got=$(SH 'exec < f; xargs -n1 "$1" -c "exit 255" 2>/dev/null; xargs echo' /bin/sh)
[[ $got == 'second third' ]] && ok 'same file continues after the fatal item' || no "same file: '$got'"
got=$(SH 'xargs -n1 "$1" -c "exit 255" < f 2>/dev/null; xargs echo < g' /bin/sh)
[[ $got == other ]] && ok 'next redirection reads no stale bytes' || no "redirection: '$got'"

echo "r98-a3-006: $pass passed, $fail failed"
[[ $fail == 0 ]]
