#!/bin/bash
# r97-a3-003: keep default block reads fast and exercise sed's exact
# record consumption with -u, which also enables live output.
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

# With -u the next reader starts after the records sed read, unless an
# address already looked ahead.
[[ $(cat n | SH 'sed -u 5000q > /dev/null; head -n 1') == 5001 ]] && ok 'sed 5000q leaves line 5001' \
  || no "q boundary: $(cat n | SH 'sed -u 5000q > /dev/null; head -n 1')"
[[ $(cat n | SH 'sed -un "N;5000q" > /dev/null; head -n 1') == 5001 ]] && ok 'N then q boundary' || no 'N;q'
for flags in '' '-u'; do
  script='sed '"$flags"' "$!q"; cat'
  got=$(printf 'a\nb\nc\n' | SH "$script")
  want=$(printf 'a\nb\nc\n' | /bin/bash --noprofile --norc -c "$script")
  [[ $got == "$want" ]] && ok "dollar lookahead ${flags:-buffered}" || no "dollar lookahead: $got"
done
mkfifo f
seq 100000 > f &
[[ $(SH 'sed -u 3q > /dev/null; sed -u 2q; head -n 1' < f | flat) == '4 5 6 ' ]] && ok 'FIFO boundaries' || no 'FIFO'
wait
long=$(head -c 200000 /dev/zero | tr '\0' x)
len='{ IFS= read -r l; echo ${#l}; }'
[[ $(printf '%s\n%s\nz\n' "$long" "$long" | SH "sed -u 1q | $len; sed -u 1q | $len; sed -u 1q") == $'200000\n200000\nz' ]] \
  && ok 'records longer than a block' || no 'long records'
[[ $(printf 'a\0b\0c\0' | SH 'sed -uz 1q; sed -uz ""' | tr '\0' .) == 'a.b.c.' ]] && ok 'sed -z boundary' || no '-z'
[[ $(printf 'a\nb\nc' | S s/c/C/ | od -An -c | tr -s ' ') == ' a \n b \n C' ]] && ok 'unterminated last line' \
  || no 'unterminated'
# A command that may read the same pipe sees the data after the current record.
[[ $(printf 'a\nb\nc\nd\n' | S '2r /dev/stdin' | flat) == 'a b c d ' ]] && ok 'r /dev/stdin' || no 'r /dev/stdin'
# Compare GNU for commands that read from the same input after a dollar
# address. R /dev/stdin shares sed's own stream, including its read-ahead.
cmp_last() {
  local script=$1 flags=$2 got want
  got=$(printf 'a\nb\nc\nd\n' | SH 'sed $2 "$1"; echo "rc=$?"; cat' "$script" "$flags")
  want=$(printf 'a\nb\nc\nd\n' | /bin/bash --noprofile --norc -c 'sed $2 "$1"; echo "rc=$?"; cat' _ "$script" "$flags")
  [[ $got == "$want" ]] && ok "sed ${flags:-buffered} '$script'" || no "sed '$script': $got (GNU: $want)"
}
for flags in '' '-u'; do
  cmp_last '$!r /dev/stdin' "$flags"
  cmp_last '/b/,$r /dev/stdin' "$flags"
  cmp_last 'p;$!R /dev/stdin' "$flags"
  # Our shell has an empty PATH here, and so has what sed starts.
  cmp_last '$!e /bin/cat' "$flags"
  cmp_last '$!s,b,/bin/cat,e' "$flags"
done
printf 'x\ny\n' > primary
for flags in '' '-u'; do
  got=$(printf 'a\nb\nc\nd\n' | S $flags 'R /dev/stdin' primary -)
  want=$(printf 'a\nb\nc\nd\n' | /usr/bin/sed $flags 'R /dev/stdin' primary -)
  [[ $got == "$want" ]] && ok "sed ${flags:-buffered} R before a stdin operand" \
    || no "R before a stdin operand: $got (GNU: $want)"
done
live_r() {
  { printf 'a\nb\n'; sleep 1; printf 'c\nd\ne\n'; } |
    "$@" 'sed "p;\$!R /dev/stdin"; echo "rc=$?"'
}
[[ $(live_r SH) == "$(live_r /bin/bash --noprofile --norc -c)" ]] \
  && ok "sed 'p;\$!R /dev/stdin' with a live producer" || no 'live R'
# SIGPIPE on output: the records sed read are removed before the signal ends
# it, so the next reader gets no record twice.
got=$(seq 100000 | SH 'sed -un p | head -n 1; s=${PIPESTATUS[0]}; head -n 1; echo "$s"' | flat)
read -r g1 g2 g3 <<< "$got"
[[ $g1 == 1 && $g2 -gt 1 && $g3 == 141 ]] && ok 'SIGPIPE leaves no read record queued' || no "SIGPIPE: $got"
got=$(SH 'sed p < <(printf "a\n") > /dev/null; sed q < <(printf "1\n2\n3\n"); sed "1e kill -s PIPE \$\$; echo held" < <(echo x)
while IFS= read -r l; do [[ $l == SigBlk:* ]] && echo "mask=[${l//[!1-9a-f]/}]"; done < /proc/$$/status')
[[ $got == $'1\nx\nmask=[]' ]] && ok 'shell and e child keep their signal mask' || no "mask: $got"
# With -u, a failed write leaves the input on a record boundary.
boundary() {   # LABEL SCRIPT
  local i torn=0 got
  for i in {1..60}; do
    got=$(seq 100000 | SH "$2"'; read -r a; read -r b; [[ $b == $((a + 1)) ]] && echo ok || echo "torn [$a] [$b]"' 2>/dev/null)
    [[ $got == ok ]] || { torn=$((torn + 1)); last=$got; }
  done
  (( torn == 0 )) && ok "$1: next reader on a record boundary (60 runs)" || no "$1: $torn/60 torn, $last"
}
boundary 'sed p, SIGPIPE' 'sed -u p | head -n 1 > /dev/null'
boundary 'sed i\ hello, SIGPIPE' $'sed -u "i\\\\\nhello" | head -n 1 > /dev/null'
boundary 'sed p, SIGPIPE ignored' "trap '' PIPE; sed -u p | head -n 1 > /dev/null"
# Exercise the boundary with a producer that writes chunks ending within records.
if command -v python3 > /dev/null; then
  cat > chunks.py <<'PY'
import os, sys, time
data = b"".join(b"%d\n" % i for i in range(1, 100001))
try:
    for i in range(0, len(data), 999):
        os.write(1, data[i:i + 999]); time.sleep(0.002)
except BrokenPipeError:
    pass
PY
  for pre in '' "trap '' PIPE; "; do
    torn=0
    for i in {1..20}; do
      got=$(python3 -I chunks.py | SH "${pre}"'sed -u p | head -n 1 > /dev/null; read -r a; read -r b; [[ $b == $((a + 1)) ]] && echo ok || echo "torn [$a] [$b]"' 2>/dev/null)
      [[ $got == ok ]] || { torn=$((torn + 1)); last=$got; }
    done
    (( torn == 0 )) && ok "${pre}sed p, chunked producer: record boundary (20 runs)" || no "${pre}chunked: $torn/20 torn, $last"
  done
else
  ok 'chunked producer boundary (skipped: no python3)'
fi
# Records much longer than a block.
big=$(head -c 200000 /dev/zero | tr '\0' x)
for i in {1..12}; do printf '%d%s\n' "$i" "$big"; done > big
bigtorn=0
for i in {1..15}; do
  for pre in '' "trap '' PIPE; "; do
    got=$(SH "${pre}"'sed -u p | head -c 1 > /dev/null; read -r a; read -r b; echo "${a%%x*} ${#a} ${b%%x*} ${#b}"' < <(cat big) 2>/dev/null)
    read -r n1 l1 n2 l2 <<< "$got"
    [[ $n2 == $((n1 + 1)) && $l1 == $((200000 + ${#n1})) && $l2 == $((200000 + ${#n2})) ]] \
      || { bigtorn=$((bigtorn + 1)); lastbig=$got; }
  done
done
(( bigtorn == 0 )) && ok 'records longer than a block stay whole after SIGPIPE (30 runs)' \
  || no "long records torn $bigtorn/30: $lastbig"
# = and l write without a status check; a held SIGPIPE still ends sed
# silently (141, no message), as at the write itself.
for cmd in = l; do
  bad=0
  for i in {1..20}; do
    seq 100000 | SH "sed -n '$cmd' > >(head -c 1 > /dev/null)" 2> err; rc=$?
    [[ $rc == 141 && ! -s err ]] || { bad=$((bad + 1)); lastrc="rc=$rc $(<err)"; }
  done
  (( bad == 0 )) && ok "sed -n $cmd into an early-closing reader dies silently by SIGPIPE" \
    || no "sed -n $cmd: $bad/20 $lastrc"
done
# A second reader can take one complete line between two unbuffered reads.
mkfifo ff gg
long=$(head -c 70000 /dev/zero | tr '\0' x)
got=$({ seq 10; sleep 1; seq 11 20; } | SH 'exec 3<&0
{ exec 4<>gg; IFS= read -r x < ff; head -c 2 <&3 > /dev/null; head -c 70001 <&4 > /dev/null; } &
exec 3<&-
sed -u -n "1w ff
1{h;s/.*/$1/;w gg
g;}
p"; echo "rc=$?"; wait' "$long" 2>&1 | flat)
[[ $got == '1 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 rc=0 ' ]] \
  && ok 'second reader gets exactly one line' || no "second reader: $got"
# A failed unbuffered write ends the input before opening the next operand.
printf 'z\n' > z
got=$(seq 3000 | SH 'sed p > /dev/full' 2>&1)
[[ $got == *' stdout: '* ]] && ok 'write failure names stdout' || no "name: $got"
if command -v strace > /dev/null; then
  { printf 'a\n'; sleep 1; printf 'b\n'; } | strace -f -qq -e trace=openat,open -o "$d/so" \
    "$bash" --noprofile --norc -c 'PATH=; sed -u p - z > /dev/full' 2>/dev/null; rc=$?
  [[ $rc == 4 ]] && ! grep -q '"z"' "$d/so" && ok 'failed flush stops the input' || no "flush: rc=$rc"
else
  ok 'failed flush stops the input (skipped: no strace)'
fi
# An unbuffered socket read leaves the next record queued.
if command -v python3 > /dev/null; then
  got=$(python3 -I -c '
import socket, subprocess, sys
a, b = socket.socketpair()
a.sendall(b"".join(b"%d\n" % i for i in range(1, 3001))); a.shutdown(socket.SHUT_WR)
r = subprocess.run([sys.argv[1], "--noprofile", "--norc", "-c", "PATH=; sed -u 1500q > /dev/null; head -n 1"],
                   stdin=b, capture_output=True)
sys.stdout.write(r.stdout.decode())' "$bash")
  [[ $got == 1501 ]] && ok 'socket boundary' || no "socket: $got"
else
  ok 'socket boundary (skipped: no python3)'
fi
# Output still follows input that arrives slowly.
got=$(SECONDS=0; { printf 'a\n'; sleep 2; printf 'b\n'; } | S -u s/a/A/ | { IFS= read -r l; printf '%s %s' "$l" "$SECONDS"; } )
[[ ${got%% *} == A && ${got##* } -lt 2 ]] && ok 'output not held until EOF' || no "live: $got"
SH 'sed p > /dev/full' 2>/dev/null <<< a; rc=$?
printf 'a\nb\n' | SH 'sed p > /dev/full' 2>/dev/null; rc2=$?
[[ $rc == 4 && $rc2 == 4 ]] && ok 'write failure status 4' || no "full: $rc $rc2"

echo "r97-a3-003: $pass passed, $fail failed"
(( fail == 0 ))
