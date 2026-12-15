#!/bin/bash
# r97-a3-004: head -n N reads a pipe in peeked blocks. It read a pipe one
# byte per read(2) call so that the next reader starts right after the Nth
# line (about 3 s per million lines). Now it peeks at a block (tee(2) on a
# pipe, MSG_PEEK on a socket) and removes exactly the bytes through the Nth
# delimiter, so the next reader still starts there. Seekable input is still
# repositioned just after the last line printed.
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
[[ $(cat n | SH 'head -n 5000 > /dev/null; head -n 1') == 5001 ]] && ok 'pipe boundary after 5000 lines' \
  || no "pipe boundary: $(cat n | SH 'head -n 5000 > /dev/null; head -n 1')"
[[ $(printf 'a\nb\nc\n' | SH 'head -n 1; IFS= read -r l; echo "read:$l"; head -n 5' | flat) == 'a read:b c ' ]] \
  && ok 'shell read after head' || no 'shell read'
mkfifo f
seq 100000 > f &
[[ $(SH 'head -n 3 > /dev/null; head -n 2; head -n 1' < f | flat) == '4 5 6 ' ]] && ok 'FIFO boundaries' || no 'FIFO'
wait
long=$(head -c 200000 /dev/zero | tr '\0' x)
len='{ IFS= read -r l; echo ${#l}; }'
[[ $(printf '%s\n%s\nz\n' "$long" "$long" | SH "head -n 1 | $len; head -n 1 | $len; head -n 1") == $'200000\n200000\nz' ]] \
  && ok 'lines longer than a block' || no 'long lines'
[[ $(printf 'a\0b\0c\0' | SH 'head -z -n 1; head -c 100' | tr '\0' .) == 'a.b.c.' ]] && ok 'head -z boundary' || no '-z'
[[ $(printf 'a\nb\nc' | H -n 5 | od -An -c | tr -s ' ') == ' a \n b \n c' ]] && ok 'unterminated last line' \
  || no 'unterminated'
[[ $(seq 100 | H -n -97 | flat) == '1 2 3 ' && $(seq 100 | H -c 4 | flat) == '1 2 ' ]] \
  && ok '-n -N and -c unchanged' || no '-n -N / -c'
# A live producer: head returns as soon as it has N lines.
got=$(SECONDS=0; { printf '1\n2\n'; sleep 3; } | { H -n 2 > /dev/null; echo "$SECONDS"; } )
(( got < 3 )) && ok 'returns without waiting for EOF' || no "live: $got s"
# A regular file on stdin is repositioned just after the last line.
[[ $(SH '{ head -n 2 > /dev/null; head -n 1; }' < small) == 3 ]] && ok 'seekable offset after line 2' || no 'seekable'
# A socket is peeked too.
if command -v python3 > /dev/null; then
  got=$(python3 -I -c '
import socket, subprocess, sys
a, b = socket.socketpair()
a.sendall(b"".join(b"%d\n" % i for i in range(1, 3001))); a.shutdown(socket.SHUT_WR)
r = subprocess.run([sys.argv[1], "--noprofile", "--norc", "-c", "PATH=; head -n 1500 > /dev/null; head -n 1"],
                   stdin=b, capture_output=True)
sys.stdout.write(r.stdout.decode())' "$bash")
  [[ $got == 1501 ]] && ok 'socket boundary' || no "socket: $got"
else
  ok 'socket boundary (skipped: no python3)'
fi

echo "r97-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
