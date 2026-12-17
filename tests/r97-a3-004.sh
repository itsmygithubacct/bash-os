#!/bin/bash
# r97-a3-004: keep block reads fast, with GNU read-ahead on streams and
# the exact final offset on seekable input.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r97-a3-004.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
SH() { "$bash" --noprofile --norc -c "PATH=; $1" sh "${@:2}"; }
H() { "$bash" --noprofile --norc -c 'PATH=; head "$@"' head "$@"; }
if ! "$bash" --noprofile --norc -c '[[ $(type -t head) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no head builtin'; exit 0
fi
cd "$d" || exit 1
seq 1000000 > n
seq 100000 > small
flat() { tr '\n' ' '; }

# Read-call count where strace exists (a byte reader makes ~590,000 calls
# on 100,000 lines), else a wall-clock bound on 1,000,000 lines.
if command -v strace > /dev/null; then
  cat small | strace -f -qq -e trace=read,readv,tee -o "$d/st" \
    "$bash" --noprofile --norc -c 'PATH=; head -n 99999' > /dev/null
  c=$(grep -c . "$d/st")
  (( c < 2000 )) && ok "head -n 99999 reads a pipe in blocks ($c calls)" || no "head: $c read calls"
else
  s=$(date +%s%N); cat n | H -n 999999 > /dev/null; e=$(date +%s%N)
  (( (e - s) / 1000000 <= 1500 )) && ok 'head -n 999999 pipe within 1.5 s' || no "head: $(( (e - s) / 1000000 )) ms"
fi

[[ $(cat n | H -n 999999 | tail -n 1) == 999999 ]] && ok 'head -n 999999 output' || no 'output'
oracle() { /bin/bash --noprofile --norc -c "$1"; }
compare_pipe() {
  local label=$1 input=$2 script=$3 got want
  got=$(printf '%b' "$input" | SH "$script")
  want=$(printf '%b' "$input" | oracle "$script")
  [[ $got == "$want" ]] && ok "$label" || no "$label: $got (GNU: $want)"
}
compare_pipe 'shell read after head' 'a\nb\nc\n' 'head -n 1; IFS= read -r l; echo "read:$l"; head -n 5'
compare_pipe 'head -z pipe read-ahead' 'a\0b\0c\0' 'head -z -n 1; head -c 100 | /usr/bin/tr "\0" .'
mkfifo f
fifo_result() {
  printf '1\n2\n3\n4\n5\n6\n' > f &
  local writer=$!
  "$1" 'head -n 3 > /dev/null; head -n 2; head -n 1' < f
  wait "$writer"
}
[[ $(fifo_result SH) == "$(fifo_result oracle)" ]] && ok 'FIFO read-ahead' || no 'FIFO'
long=$(head -c 200000 /dev/zero | tr '\0' x)
len='{ IFS= read -r l; echo ${#l}; }'
[[ $(printf '%s\nz\n' "$long" | SH "head -n 1 | $len") == 200000 ]] \
  && ok 'line longer than a block' || no 'long line'
[[ $(printf 'a\nb\nc' | H -n 5 | od -An -c | tr -s ' ') == ' a \n b \n c' ]] && ok 'unterminated last line' \
  || no 'unterminated'
[[ $(seq 100 | H -n -97 | flat) == '1 2 3 ' && $(seq 100 | H -c 4 | flat) == '1 2 ' ]] \
  && ok '-n -N and -c unchanged' || no '-n -N / -c'
# A live producer: head returns as soon as it has N lines.
got=$(SECONDS=0; { printf '1\n2\n'; sleep 3; } | { H -n 2 > /dev/null; echo "$SECONDS"; } )
(( got < 3 )) && ok 'returns without waiting for EOF' || no "live: $got s"
# A regular file on stdin is repositioned just after the last line.
[[ $(SH '{ head -n 2 > /dev/null; head -n 1; }' < small) == 3 ]] && ok 'seekable offset after line 2' || no 'seekable'
# Preload the socket so both programs receive the same queued input.
if python3 -I - "$bash" <<'PYTHON'
import socket
import subprocess
import sys

results = []
for binary, prefix in ((sys.argv[1], 'PATH=; '), ('/bin/bash', '')):
    sender, receiver = socket.socketpair()
    with sender, receiver:
        sender.sendall(b''.join(b'%d\n' % i for i in range(1, 3001)))
        sender.shutdown(socket.SHUT_WR)
        p = subprocess.run([binary, '--noprofile', '--norc', '-c',
                            prefix + 'head -n 1500; head -n 1'],
                           stdin=receiver, capture_output=True, timeout=5)
        results.append((p.returncode, p.stdout, p.stderr))
assert results[0] == results[1], results
PYTHON
then
  ok 'socket read-ahead'
else
  no 'socket read-ahead'
fi

echo "r97-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
