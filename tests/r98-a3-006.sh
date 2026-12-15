#!/bin/bash
# r98-a3-006: xargs -n and -L run a command as soon as its batch is
# complete. They read one argument past a full batch before running it, so
# on a slow pipe the first command waited for the next line or EOF
# (`tail -f queue | xargs -n1 handler` lagged one item behind). Only a batch
# that -s fills still waits for the argument that does not fit. A seekable
# stdin is left where GNU xargs 4.10 leaves it, with no bytes buffered, so a
# later redirection never reads stale bytes.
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
# whether it came within 1 s (EPOCHREALTIME, in microseconds).
first() {
  local input=$1 s e; shift
  { printf "$input"; sleep 2; printf 'late\n'; } | SH 'xargs "$@" echo' "$@" |
    { s=${EPOCHREALTIME/./}; IFS= read -r l; e=${EPOCHREALTIME/./}
      printf '%s|%s' "$l" $(( e - s < 1000000 )); cat > /dev/null; }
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

# -x drops an incomplete batch when a quote error ends the input.
got=$(printf 'a b c q"\n' | SH 'xargs -x -n2 echo' 2>/dev/null | tr '\n' '|')
[[ $got == 'a b|' ]] && ok 'xargs -x -n2 drops the incomplete batch at a quote error' || no "-x quote: '$got'"
# "argument line too long" after a failed command exits 123, as GNU does.
printf 'a %0100d\n' 0 | SH 'xargs -s 20 -n1 "$1"' /bin/false 2>/dev/null
[[ $? == 123 ]] && ok 'argument line too long after a failure exits 123' || no 'too long after a failure: not 123'
# A script read from stdin: xargs reads the rest of it, as GNU xargs does.
printf 'PATH=\nxargs echo got:\na b\nc\n' > s
got=$("$bash" --noprofile --norc < s 2>&1)
[[ $got == 'got: a b c' ]] && ok 'xargs reads the rest of a script on stdin' || no "script on stdin: '$got'"
# The default command buffer is GNU's 131072 bytes, not 64 KiB.
got=$(printf '%07d\n' {1..20000} | SH 'xargs "$1" -c "echo \$#" sh 2>/dev/null' /bin/sh | head -n1)
(( got > 8192 && got < 16384 )) && ok 'xargs default batch fills 128 KiB' || no "default batch: '$got'"

# Under a reduced stack limit exec also charges 8 bytes per argument
# pointer: batches still fit (GNU halves on E2BIG), so nothing fails or is
# lost, in a subshell so the limit stays there.
got=$( (ulimit -s 1024 && printf '%d\n' {1..100000} |
        SH 'xargs "$1" -c "echo \$#" sh; echo "rc=$?"' /bin/sh) | {
        t=0; while read -r n; do [[ $n == rc=* ]] && r=$n || t=$((t + n)); done; echo "$t $r"; })
[[ $got == '100000 rc=0' ]] && ok 'ulimit -s 1024: all arguments run, exit 0' || no "ulimit -s 1024: '$got'"
got=$( (ulimit -s 1024 && printf 'ab\n%.0s' {1..60000} | SH 'xargs "$1"; echo "rc=$?"' /bin/true) )
[[ $got == rc=0 ]] && ok 'ulimit -s 1024: 60000 short arguments' || no "ulimit -s 1024 short: '$got'"
# An argument longer than exec's per-string limit: the batch is halved and
# the part before it runs; the argument alone cannot run, which stops xargs
# with status 1, as in GNU.
if pf=$(type -P printf); then
  got=$(printf 'a\nb\n%0140000d\nc\nd\n' 0 | SH 'xargs -s 2000000 "$1" "<%.3s>" 2>&1; echo " rc=$?"' "$pf")
  [[ $got == "<a><b>xargs: can't call exec() due to argument size restrictions"$'\n'" rc=1" ]] \
    && ok 'E2BIG halves the batch, then stops at the oversized argument' || no "E2BIG: '${got:0:200}'"
fi

# Where the next reader of a seekable file starts, as with GNU xargs 4.10.
# The file has 8-byte lines, so every block boundary is a line boundary.
printf '%07d\n' {1..2500} > f
echo other > g
bs=$(stat -c %o f)
(( bs > 0 && bs < 8192 )) || bs=8192          # glibc's stdio buffer size
block=$(printf '%07d' $(( bs / 8 + 1 )))
after() { SH "exec < f; $1 2>/dev/null; IFS= read -r l; echo \"\$l\"" /bin/sh; }
# 255 or a signal: GNU reads on to its next command line, then exits without
# repositioning stdin, which is left at the end of its stdio block.
got=$(after 'xargs -n1 "$1" -c "exit 255"')
[[ $got == "$block" ]] && ok 'exit 255 leaves the file at the end of the stdio block' || no "255: '$got', want '$block'"
got=$(after 'xargs -L1 "$1" -c "kill -TERM \$\$"')
[[ $got == "$block" ]] && ok 'a signal leaves the file at the end of the stdio block' || no "signal: '$got', want '$block'"
# A command that cannot run: the first unread byte.
got=$(after 'xargs -n1 /nonexistent/cmd')
[[ $got == 0000002 ]] && ok 'exit 127 leaves the file at the first unread byte' || no "127: '$got'"
# -E: just after the end string.
got=$(after 'xargs -E 0000003 echo >/dev/null')
[[ $got == 0000004 ]] && ok 'xargs -E leaves the file after the end string' || no "-E: '$got'"
# A different redirection sees only its own file.
got=$(SH 'xargs -n1 "$1" -c "exit 255" < f 2>/dev/null; xargs echo < g' /bin/sh)
[[ $got == other ]] && ok 'next redirection reads no stale bytes' || no "redirection: '$got'"

echo "r98-a3-006: $pass passed, $fail failed"
[[ $fail == 0 ]]
