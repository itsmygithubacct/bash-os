#!/bin/bash
# r97-a3-003: sed reads a pipe in peeked blocks. It read a pipe one byte
# per read(2) call so that a quitting script leaves the rest for the next
# reader (about 4 s per million lines). Now it peeks at a block (tee(2) on a
# pipe, MSG_PEEK on a socket) and removes only the records the script has
# read, so the next reader still starts right after them. Output written
# for pipe input is buffered and flushed before each wait for input.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r97-a3-003.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
SH() { "$bash" --noprofile --norc -c "PATH=; $1" sh "${@:2}"; }
S() { "$bash" --noprofile --norc -c 'PATH=; sed "$@"' sed "$@"; }
if ! "$bash" --noprofile --norc -c '[[ $(type -t sed) == builtin && $(type -t head) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no sed and head builtins'; exit 0
fi
cd "$d" || exit 1
seq 1000000 > n
seq 100000 > small
flat() { tr '\n' ' '; }

# Read-call count where strace exists (a byte reader makes ~590,000 calls
# on 100,000 lines), else a wall-clock bound on 1,000,000 lines.
speed() {   # LABEL SED-ARGS...
  local label=$1 c s e; shift
  if command -v strace > /dev/null; then
    cat small | strace -f -qq -e trace=read,readv,tee -o "$d/st" \
      "$bash" --noprofile --norc -c 'PATH=; sed "$@"' sed "$@" > /dev/null
    c=$(grep -c . "$d/st")
    (( c < 2000 )) && ok "$label reads a pipe in blocks ($c calls)" || no "$label: $c read calls"
  else
    s=$(date +%s%N); cat n | S "$@" > /dev/null; e=$(date +%s%N)
    (( (e - s) / 1000000 <= 1500 )) && ok "$label pipe within 1.5 s" || no "$label: $(( (e - s) / 1000000 )) ms"
  fi
}
speed 'sed s/0/o/' s/0/o/
speed 'sed -n 99999p' -n 99999p
speed 'sed 99999q' 99999q
speed "sed -n '\$p'" -n '$p'

[[ $(cat n | S s/0/o/ | tail -n 2 | flat) == '999999 1o00000 ' ]] && ok 'sed s/0/o/ output' || no 's output'
[[ $(cat n | S -n '$p') == 1000000 ]] && ok "sed -n '\$p' output" || no '$p output'

# Exact consumption: the next reader starts after the records sed read.
[[ $(cat n | SH 'sed 5000q > /dev/null; head -n 1') == 5001 ]] && ok 'sed 5000q leaves line 5001' \
  || no "q boundary: $(cat n | SH 'sed 5000q > /dev/null; head -n 1')"
[[ $(cat n | SH 'sed -n "\$!N;5000q" > /dev/null; head -n 1') == 5001 ]] && ok 'N then q boundary' || no 'N;q'
[[ $(printf 'a\nb\nc\n' | SH 'sed "\$!q"; head -n 1' | flat) == 'a b ' ]] && ok '$ lookahead consumes nothing' \
  || no '$ lookahead'
mkfifo f
seq 100000 > f &
[[ $(SH 'sed 3q > /dev/null; sed 2q; head -n 1' < f | flat) == '4 5 6 ' ]] && ok 'FIFO boundaries' || no 'FIFO'
wait
long=$(head -c 200000 /dev/zero | tr '\0' x)
len='{ IFS= read -r l; echo ${#l}; }'
[[ $(printf '%s\n%s\nz\n' "$long" "$long" | SH "sed 1q | $len; sed 1q | $len; sed 1q") == $'200000\n200000\nz' ]] \
  && ok 'records longer than a block' || no 'long records'
[[ $(printf 'a\0b\0c\0' | SH 'sed -z 1q; sed -z ""' | tr '\0' .) == 'a.b.c.' ]] && ok 'sed -z boundary' || no '-z'
[[ $(printf 'a\nb\nc' | S s/c/C/ | od -An -c | tr -s ' ') == ' a \n b \n C' ]] && ok 'unterminated last line' \
  || no 'unterminated'
# A command that may read the same pipe sees the data after the current record.
[[ $(printf 'a\nb\nc\nd\n' | S '2r /dev/stdin' | flat) == 'a b c d ' ]] && ok 'r /dev/stdin' || no 'r /dev/stdin'
# Such a command with a `$` address: the address peeks again, so the read
# records are removed only after it matched. Expected output is the byte
# reader's (GNU sed agrees for the r cases; it over-reads for R and e).
cmp_last() {   # SCRIPT EXPECTED
  local got
  got=$(printf 'a\nb\nc\nd\n' | SH 'sed "$1"; echo "rc=$?"; head -n 1' "$1" 2>&1 | flat)
  [[ $got == "$2" ]] && ok "sed '$1' from a pipe" || no "sed '$1': $got"
}
cmp_last '$!r /dev/stdin' 'a b c d rc=0 '
cmp_last '/b/,$r /dev/stdin' 'a b c d rc=0 '
cmp_last 'p;$!R /dev/stdin' 'a a b rc=0 '
cmp_last '$!e cat' 'b c d a rc=0 '
cmp_last '$!s/b/cat/e' 'a c d rc=0 '
got=$({ printf 'a\nb\n'; sleep 1; printf 'c\nd\ne\n'; } | SH 'sed "p;\$!R /dev/stdin"; echo "rc=$?"' 2>&1 | flat)
[[ $got == 'a a b c c d rc=0 ' ]] && ok "sed 'p;\$!R /dev/stdin' with a live producer" || no "live R: $got"
# SIGPIPE on output: the records sed read are removed before the signal ends
# it, so the next reader gets no record twice.
got=$(seq 100000 | SH 'sed -n p | head -n 1; s=${PIPESTATUS[0]}; head -n 1; echo "$s"' | flat)
read -r g1 g2 g3 <<< "$got"
[[ $g1 == 1 && $g2 -gt 1 && $g3 == 141 ]] && ok 'SIGPIPE leaves no read record queued' || no "SIGPIPE: $got"
got=$(SH 'sed p < <(printf "a\n") > /dev/null; sed q < <(printf "1\n2\n3\n"); sed "1e kill -s PIPE \$\$; echo held" < <(echo x)
while IFS= read -r l; do [[ $l == SigBlk:* ]] && echo "mask=[${l//[!1-9a-f]/}]"; done < /proc/$$/status')
[[ $got == $'1\nx\nmask=[]' ]] && ok 'shell and e child keep their signal mask' || no "mask: $got"
# Another reader that takes peeked bytes is reported, not handed out twice.
mkfifo ff gg
long=$(head -c 70000 /dev/zero | tr '\0' x)
got=$({ seq 10; sleep 1; seq 11 20; } | SH 'exec 3<&0
{ exec 4<>gg; IFS= read -r x < ff; head -c 2 <&3 > /dev/null; head -c 70001 <&4 > /dev/null; } &
exec 3<&-
sed -u -n "1w ff
1{h;s/.*/$1/;w gg
g;}
p"; echo "rc=$?"; wait' "$long" 2>&1 | flat)
# (The byte reader never holds a peeked copy: the other reader gets line 2.)
[[ $got == *'input changed while it was peeked rc=4 ' || $got == '1 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 rc=0 ' ]] \
  && ok 'second reader is detected' || no "second reader: $got"
# A failed flush before a peek ends the input instead of opening the next
# operand; the message names stdout.
printf 'z\n' > z
got=$(seq 3000 | SH 'sed p > /dev/full' 2>&1)
[[ $got == *' stdout: '* ]] && ok 'write failure names stdout' || no "name: $got"
if command -v strace > /dev/null; then
  { printf 'a\n'; sleep 1; printf 'b\n'; } | strace -f -qq -e trace=openat,open -o "$d/so" \
    "$bash" --noprofile --norc -c 'PATH=; sed p - z > /dev/full' 2>/dev/null; rc=$?
  [[ $rc == 4 ]] && ! grep -q '"z"' "$d/so" && ok 'failed flush stops the input' || no "flush: rc=$rc"
else
  ok 'failed flush stops the input (skipped: no strace)'
fi
# A socket is peeked too.
if command -v python3 > /dev/null; then
  got=$(python3 -I -c '
import socket, subprocess, sys
a, b = socket.socketpair()
a.sendall(b"".join(b"%d\n" % i for i in range(1, 3001))); a.shutdown(socket.SHUT_WR)
r = subprocess.run([sys.argv[1], "--noprofile", "--norc", "-c", "PATH=; sed 1500q > /dev/null; head -n 1"],
                   stdin=b, capture_output=True)
sys.stdout.write(r.stdout.decode())' "$bash")
  [[ $got == 1501 ]] && ok 'socket boundary' || no "socket: $got"
else
  ok 'socket boundary (skipped: no python3)'
fi
# Output still follows input that arrives slowly.
got=$(SECONDS=0; { printf 'a\n'; sleep 2; printf 'b\n'; } | S s/a/A/ | { IFS= read -r l; printf '%s %s' "$l" "$SECONDS"; } )
[[ ${got%% *} == A && ${got##* } -lt 2 ]] && ok 'output not held until EOF' || no "live: $got"
SH 'sed p > /dev/full' 2>/dev/null <<< a; rc=$?
printf 'a\nb\n' | SH 'sed p > /dev/full' 2>/dev/null; rc2=$?
[[ $rc == 4 && $rc2 == 4 ]] && ok 'write failure status 4' || no "full: $rc $rc2"

echo "r97-a3-003: $pass passed, $fail failed"
(( fail == 0 ))
