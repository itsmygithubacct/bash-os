#!/bin/bash
# Disposable test VM only. Run with /bin/bash after copying out/bash to /root.
# This changes the service directory, login records, credentials and limits.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname ]] || exit 77
for d in a b; do
    disk=/dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH${d^^}
    [[ $(<"/sys/block/sd$d/size") == 1048576 && -b $disk &&
       ( $disk -ef /dev/sda || $disk -ef /dev/sdb ) ]] || exit 77
done
[[ ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB ]] || exit 77
ulimit -v 4000000 -t 60
os=/root/bash
if [[ $# == 0 ]]; then
    mkdir -p /srv/fixture
    script=$(realpath "$0")
    cd /srv/fixture
    for side in debian builtin; do
        shell=/bin/bash
        [[ $side == debian ]] || shell=$os
        work=$(mktemp -d "$PWD/$side.XXXXXX")
        (cd "$work"; timeout 50 "$shell" "$script" "$side") >"$side.out" 2>&1 ||
            { tail -30 "$side.out"; exit 1; }
    done
    diff -u debian.out builtin.out
    cat builtin.out
    exit
fi
if [[ $1 == debian ]]; then
    control () { "$os" -c 'sv "$@"' sv "$@"; }
else
    for c in runsv runsvdir runsvchdir chpst utmpset svlogd; do [[ $(type -t "$c") == builtin ]]; done
    control () { /usr/bin/sv "$@"; }
fi
await () {
    for ((i=0;i<160;i++)); do
        if "$@"; then return 0; fi
        sleep .05
    done
    echo "timeout waiting for $*" >&2
    exit 1
}
state () { [[ -f $1/supervise/stat && $(<"$1/supervise/stat") == "$2" ]]; }
mkdir -p svc/log svc/control
touch svc/down
printf '#!/bin/sh\necho start\nexec sleep 30\n' >svc/run
printf '#!/bin/sh\necho "$@" >result\necho end\n' >svc/finish
printf '#!/bin/sh\nexec cat >messages\n' >svc/log/run
printf '#!/bin/sh\necho hook >called\n' >svc/control/1
chmod +x svc/{run,finish,log/run,control/1}
runsv svc & p=$!
await state svc down
await state svc/log run
[[ $(wc -c <svc/supervise/status) == 20 ]]
if runsv svc; then exit 1; else [[ $? == 111 ]]; fi
control up ./svc
await state svc run
control status ./svc | grep -Eq '^run: .*; run: log:'
control pause ./svc
await state svc 'run, paused'
control cont ./svc
await state svc run
control 1 ./svc
await test -f svc/called
control down ./svc
await test -f svc/result
await state svc down
[[ $(<svc/result) == '-1 15' ]]
control once ./svc
await state svc 'run, want down'
started_twice () { [[ $(grep -c start svc/log/messages) == 2 ]]; }
await started_twice
control exit ./svc
wait "$p"
cat svc/result svc/log/messages
echo supervision-ok

mkdir -p watch/.skip watch/item
touch watch/item/down watch/.skip/down
runsvdir -P watch & p=$!
await state watch/item down
[[ ! -e watch/.skip/supervise ]]
mv watch/item removed
gone () { ! /usr/bin/sv status "./$1" >/dev/null; }
await gone removed
mkdir -p second
touch second/down
ln -s ../second watch/alias
await state second down
kill -HUP "$p"
if wait "$p"; then exit 1; else [[ $? == 111 ]]; fi
await gone second
echo directory-ok
runsvdir missing 'log: ..............................................................' & p=$!
has_log () { grep -aq 'file does not exist' "/proc/$p/cmdline"; }
await has_log
kill -TERM "$p"
wait "$p"

mkdir logs filtered
printf 's12\nn2\n!tr a-z A-Z; cat <&4; echo state >&5\n' >logs/config
printf 'pmark \n-*\n+keep*\nekeep*\n' >filtered/config
printf 'abcde\nabcde\nabcde\nabcde\nabcde\nabcde\n' | svlogd -l5 logs
files=(logs/@*.s)
[[ ${#files[@]} == 3 && ! -s logs/current ]]
cat "${files[@]}"
printf 'keep\tdata\ndrop\n' | svlogd -r _ filtered
grep -Fx 'mark keep_data' filtered/current
mkdir live
mkfifo feed
exec 8<>feed
svlogd live <feed 8>&- & p=$!
echo alpha >&8
await test -s live/current
kill -ALRM "$p"
rotated () { compgen -G 'live/@*.s' >/dev/null; }
await rotated
echo pnext- >live/config
kill -HUP "$p"
sleep .4
echo beta >&8
await test -s live/current
kill -TERM "$p"
wait "$p"
exec 8>&-
grep -Fx next-beta live/current
mkdir datagrams timed
python3 - <<'PY' &
import socket, pathlib, re
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('127.0.0.1',0))
s.settimeout(6)
pathlib.Path('datagrams/config').write_text('pmark \nU127.0.0.1:%d\n'%s.getsockname()[1])
assert re.fullmatch(b'@[0-9a-f]{24} mark abcde\\.\\.\\.\n',s.recv(1024))
PY
receiver=$!
await test -s datagrams/config
printf 'abcdef\n' | svlogd -t -l5 datagrams
wait "$receiver"
[[ ! -s datagrams/current ]]
echo t1 >timed/config
{ echo record; sleep 2; } | svlogd timed
grep -Fx record timed/@*.s
echo logging-ok

chpst -U :42:43 /bin/sh -c 'echo "$UID $GID"'
chpst -u :123:456:789 /usr/bin/id -G
chpst -o 32 -c 0 -t 8 /bin/sh -c 'ulimit -n; ulimit -c; ulimit -t'
chpst -/ / -C /srv/fixture /bin/pwd
if chpst -l lock /usr/bin/chpst -L lock /bin/true; then exit 1; else [[ $? == 111 ]]; fi
echo process-ok

base=/etc/runit/runsvdir
ln -sfn default "$base/current"
runsvchdir single
runsvchdir single
[[ $(readlink "$base/previous") == default && $(readlink "$base/current") == single ]]
runsvchdir default
echo switch-ok

python3 - <<'PY'
import struct
open('/run/utmp','wb').write(struct.pack('hi32s4s32s256s',7,123,b'fixture',b'line',b'test',b'').ljust(384,b'\0'))
PY
if utmpset missing; then exit 1; else [[ $? == 111 ]]; fi
utmpset -w fixture
if utmpset fixture; then exit 1; else [[ $? == 111 ]]; fi
python3 - <<'PY'
import struct
for path,pid in [('/run/utmp',123),('/var/log/wtmp',0)]:
    b=open(path,'rb').read()[-384:]
    assert struct.unpack_from('hi',b)==(8,pid)
    assert b[8:40].rstrip(b'\0')==b'fixture' and not any(b[44:332])
PY
echo accounting-ok
