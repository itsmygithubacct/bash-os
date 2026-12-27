#!/bin/bash
# VM ONLY. Run with bash after copying this script and the candidate bash
# to the same directory. Uses a temporary printcap and a local null printer.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 && $(cat /sys/block/sdb/size) == 1048576 &&
   $(lsblk -ndo SERIAL /dev/sda /dev/sdb | sort) == $'SCRATCHA\nSCRATCHB' ]] ||
    { echo "Requires disposable test VM" >&2; exit 1; }
ulimit -v 4000000 -t 60
export LC_ALL=C TZ=UTC
candidate=$PWD/bash
work=$(mktemp -d /srv/fixture.XXXXXX)
chmod 755 "$work"
cp -p /etc/printcap "$work/original"
trap 'cp -p "$work/original" /etc/printcap; rm -rf "$work"' EXIT
cd "$work"
printf 'lp|alias:sd=%s/queue:lp=/dev/null:sh:\n' "$work" >/etc/printcap
cat >checks <<'CHECKS'
exec 2>&1
run() {
    echo "=$*"
    "$@"
    echo "rc $?"
}
run lpq
run lprm
run lprm -
run lprm -Pmissing
run lprm -Plp fixture 8
run lprm -P alias -- -x
run lprm -Pmissing -Plp
run lprm --version
run lprm -P
run lprm -x
for x in abort clean disable down enable restart start stop topq up; do
    run lpc "$x"
    run lpc "$x" missing
done
run lpc status
run lpc status alias
run lpc disable lp
run lpq
run lpc enable lp
run lpc abort lp
run lpc stop all
run lpc down lp test message
run lpq -a
run lpq
run lpc status
host=$(/bin/hostname)
for i in 011 012; do
    echo abc >"queue/dfA$i$host"
    printf 'H%s\nPfixture\nfdfA%s%s\nUdfA%s%s\nNfile%s\n' "$host" "$i" "$host" "$i" "$host" "$i" >"queue/cfA$i$host"
    /usr/bin/touch -t "202001010$i" "queue/cfA$i$host" "queue/dfA$i$host"
done
run lpq
run lpq -l
run lpq -a
run lpq -Palias fixture
run lpq 12
run lpq missing
run lpc status all
run lpc topq lp 12
run lpq
run lpc topq lp unknown
run lprm 11
run lpc status lp
run lprm fixture
run lpq
echo bad >queue/cfA013test
echo bad >queue/dfA014test
run lpc clean all
run lpc up lp
/bin/sleep 0.2
run lpc restart lp
/bin/sleep 0.2
run lpc start lp
CHECKS
for shell in /bin/bash "$candidate"; do
    if [[ $shell == "$candidate" ]]; then
        "$shell" -c 'for cmd in lpc lpq lprm lpr; do [[ $(type -t "$cmd") == builtin ]] || exit 1; done'
        result=actual
    else result=expected; fi
    mkdir queue
    chown lp:lp queue
    timeout 30 "$shell" checks >"$result"
    sleep 1
    rm -rf queue
done
diff -u expected actual
echo "$(grep -c '^=' expected) BSD queue comparisons passed"
cat >private <<'CHECKS'
set -eu
export BASHLPR_SPOOL=$PWD/spool BASHLPR_BACKEND=$PWD/backend
mkdir -m700 spool
printf '#!/bin/sh\nexec /bin/sleep 20\n' >backend
chmod +x backend
echo abc >input
lpr submit input >log 2>&1 &
child=$!
for ((i=0; i<100; i++)); do
    [[ -s log ]] && break
    /bin/sleep 0.05
done
read -r id state bytes < <(lpr list -l)
[[ $state == active && $bytes == 4 ]]
[[ $(lpq) == *"$id"* ]]
lprm "$id"
rc=0
wait "$child" || rc=$?
[[ $rc == 3 && -z $(lpr list) ]]
echo stale >spool/0123456789abcdef.lpr
lprm -
[[ -z $(lpr list) ]]
CHECKS
timeout 30 "$candidate" private

# Keep a real BSD job busy on /dev/null while checking the worker lock.
mkdir queue
chown lp:lp queue
printf '#!/bin/sh\nexec /bin/sleep 20\n' >filter
chmod 755 filter
printf 'lp:sd=%s/queue:lp=/dev/null:if=%s/filter:sh:\n' "$work" "$work" >/etc/printcap
echo test | timeout 5 /usr/bin/lpr
cat >active <<'CHECKS'
set -eu
wait_for_job() {
    for ((i=0; i<100; i++)); do
        [[ $(lpq) == *'active '* ]] && return
        /bin/sleep 0.05
    done
    return 1
}
wait_for_job
read -r pid <queue/lock
[[ $(lpc abort lp) == *"daemon (pid $pid) killed"* ]]
for ((i=0; i<100; i++)); do
    [[ $(lpq) == *'no daemon present'* ]] && break
    /bin/sleep 0.05
done
[[ $(lpq) == *'no daemon present'* ]]
lpc start lp
wait_for_job
lprm
[[ $(lpq) == *'no entries'* ]]
CHECKS
timeout 30 "$candidate" active
