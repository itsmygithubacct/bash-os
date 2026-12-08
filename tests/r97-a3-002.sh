#!/bin/bash
# r97-a3-002: tail -n N and tail -n +N read a pipe in blocks. Line mode
# used unbuffered stdio on a pipe, so every byte cost a read(2) call
# (about 3 s per million lines) although tail reads a pipe to EOF in every
# mode and leaves nothing for a later reader. Output is unchanged.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r97-a3-002.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
T() { "$bash" --noprofile --norc -c 'PATH=; tail "$@"' tail "$@"; }
if ! "$bash" --noprofile --norc -c '[[ $(type -t tail) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no tail builtin'; exit 0
fi
cd "$d" || exit 1
seq 1000000 > n
flat() { tr '\n' ' '; }

# Read-call count where strace exists (on 100,000 lines a byte reader
# makes ~590,000 calls, 1 KiB stdio blocks ~600), else a wall-clock bound on
# 1,000,000 lines far above the block reader and far below the byte reader.
seq 100000 > small
reads() {   # ARGS...: read-type calls tail makes on a 100,000-line pipe
  cat small | strace -f -qq -e trace=read,readv,tee -o "$d/st" \
    "$bash" --noprofile --norc -c 'PATH=; tail "$@"' tail "$@" > /dev/null
  grep -c . "$d/st"
}
speed() {   # LABEL ARGS...
  local label=$1 c s e; shift
  if command -v strace > /dev/null; then
    c=$(reads "$@")
    (( c < 2000 )) && ok "$label reads a pipe in blocks ($c calls)" || no "$label: $c read calls"
  else
    s=$(date +%s%N); cat n | T "$@" > /dev/null; e=$(date +%s%N)
    (( (e - s) / 1000000 <= 1500 )) && ok "$label pipe within 1.5 s" || no "$label: $(( (e - s) / 1000000 )) ms"
  fi
}
speed 'tail -n 1' -n 1
speed 'tail -n +999999' -n +999999

[[ $(cat n | T -n 1) == 1000000 ]] && ok 'tail -n 1 output' || no 'tail -n 1 output'
[[ $(cat n | T -n +999999 | flat) == '999999 1000000 ' ]] && ok 'tail -n +N output' || no 'tail -n +N output'
[[ $(printf 'a\nb\nc' | T -n 2 | od -An -c | tr -s ' ') == ' b \n c' ]] && ok 'unterminated last line kept' \
  || no 'unterminated last line'
[[ $(printf '1\0002\0003\000' | T -z -n 2 | tr '\0' .) == '2.3.' ]] && ok 'tail -z -n 2' || no 'tail -z'
[[ $(seq 20 | T -c 6 | flat) == '19 20 ' ]] && ok 'tail -c 6 unchanged' || no 'tail -c'
long=$(head -c 300000 /dev/zero | tr '\0' x)
[[ $(printf '%s\nend\n' "$long" | T -n 2 | wc -c) == 300005 ]] && ok 'line longer than a block' \
  || no 'long line'
# Two stdin operands: the second sees EOF, as with GNU tail.
[[ $(seq 3 | T -n 1 - - | flat) == '==> standard input <== 3  ==> standard input <== ' ]] \
  && ok 'repeated - operand' || no "repeated -: $(seq 3 | T -n 1 - - | flat)"
# Fresh redirections in one shell still start over.
[[ $(printf 'a\nb\n' | "$bash" --noprofile --norc -c 'PATH=; shopt -s lastpipe
for i in 1 2; do printf "x\ny\n" | tail -n 1; done') == $'y\ny' ]] && ok 'repeated pipes in one shell' \
  || no 'repeated pipes'

echo "r97-a3-002: $pass passed, $fail failed"
(( fail == 0 ))
