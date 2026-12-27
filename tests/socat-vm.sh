#!/bin/bash
# Run with /bin/bash, once without arguments and once with --builtin.
# Files, FIFO creation, terminal settings, socket paths and TLS key material
# are exercised only inside the disposable bash-os test VM.
set -euo pipefail
[[ -f /etc/hostname && ! -s /etc/hostname &&
   $(realpath /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH[AB] | sort) == $'/dev/sda\n/dev/sdb' &&
   $(< /sys/block/sda/size) == 1048576 && $(< /sys/block/sdb/size) == 1048576 ]] || exit 77
ulimit -v 4000000 -t 60
work=$(/usr/bin/mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
umask 022
shell=/bin/bash
if [[ ${1-} == --builtin ]]; then
  shell=/root/bash
  "$shell" -c '[[ $(type -t socat) == builtin ]]'
fi
run() { /usr/bin/timeout 6 "$shell" -c 'socat "$@"' _ "$@"; }
wait_for() {
  for ((i=0;i<100;i++)); do [[ -e $1 ]] && return 0; sleep .02; done
  return 1
}
printf 'first\n' | run -u - CREATE:out,mode=0600
stat -c '%a %s' out
printf 'second\n' | run -u - OPEN:out,append
run -u OPEN:out,seek=2,readbytes=6 -
echo
printf 'new\n' | run -u - OPEN:out,trunc
printf 'more\n' | run -u - GOPEN:out
cat out
printf 'created\n' | run -u - OPEN:new,creat,excl
run -u ./new -
if run -u - OPEN:new,creat,excl </dev/null 2>/dev/null; then exit 1; else echo "exclusive $?"; fi
printf 'a,b\n' | run -u - 'CREATE:a\,b'
cat 'a,b'
printf 'capture\n' | run -r left -R right - PIPE
cmp left right
cat left
printf 'logged\n' | run -lf log -dd -u - -
grep -q 'starting data transfer loop' log
echo logged-ok
printf 'path\n' | run -u - OPEN:/dev/stdout
printf 'input\n' | run -u OPEN:/dev/stdin -
printf 'again\n' | run -W lock -u - -
[[ ! -e lock ]]
printf 'gone\n' | run -u - CREATE:temporary,unlink-close
[[ ! -e temporary ]]
printf 'one\n' | run -u - OPEN:source,creat
run -u OPEN:source,seek=1,readbytes=2 -
echo
run -T1 TCP4-LISTEN:32101,bind=127.0.0.1,reuseaddr PIPE &
pid=$!
sleep .2
printf 'tcp\n' | run -T1 - TCP4:127.0.0.1:32101
wait "$pid"
run -u -T1 UDP4-RECVFROM:32102,bind=127.0.0.1 - &
pid=$!
sleep .2
printf 'udp\n' | run -u - UDP4-SENDTO:127.0.0.1:32102
wait "$pid"
printf 'locked\n' | run -L lock -u - -
[[ ! -e lock ]]
run -u PIPE:channel - &
pid=$!
wait_for channel
printf 'fifo\n' >channel
wait "$pid"
[[ ! -e channel ]]
run UNIX-LISTEN:socket,mode=0600 PIPE &
pid=$!
wait_for socket
printf 'stream\n' | run - UNIX-CONNECT:socket
wait "$pid"
[[ ! -e socket ]]
run -u -T1 UNIX-RECV:datagram,readbytes=6 - &
pid=$!
wait_for datagram
printf 'dgram\n' | run -u - UNIX-SENDTO:datagram
wait "$pid"
run -u -T1 PTY,link=slave,rawer,wait-slave,readbytes=4 - &
pid=$!
wait_for slave
# Without a terminal of its own this script gets that one, and its end as SIGHUP.
trap '' HUP
exec 7<>slave
sleep .1
printf 'pty\n' >&7
wait "$pid"
exec 7>&-
[[ ! -L slave ]]
run -u 'EXEC:/bin/echo child,pty,rawer' -
/usr/bin/openssl req -newkey rsa:2048 -nodes -x509 -days 1 -keyout key -out cert -subj /CN=localhost -addext subjectAltName=DNS:localhost 2>/dev/null
run -T2 OPENSSL-LISTEN:32109,bind=127.0.0.1,reuseaddr,cert=cert,key=key,verify=0 PIPE &
pid=$!
sleep .3
printf 'tls\n' | run -t1 -T2 - OPENSSL:127.0.0.1:32109,cafile=cert,commonname=localhost
wait "$pid"
echo complete
