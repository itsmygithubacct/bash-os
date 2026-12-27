#!/bin/bash
# VM only. Compare mount boundaries and output failures on the disposable guest.
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname || ! -b /dev/sda || ! -b /dev/sdb ]] ||
   [[ $(cat /sys/block/sda/size) != 1048576 || $(cat /sys/block/sdb/size) != 1048576 ||
      $(cat /sys/block/vda/size) != 16777216 ]]; then
    echo "Requires the disposable test VM" >&2
    exit 1
fi
export LC_ALL=C
candidate=$PWD/bash
work=$(mktemp -d)
cd "$work"
mkdir -p fd/mnt
mount -t tmpfs -o size=1m tmpfs fd/mnt
trap 'umount fd/mnt' EXIT
touch fd/mnt/child fd/plain
cat > cases <<'CASES'
run() {
    echo "$*"
    find "$@"
    echo "status $?"
}
for opt in -xdev -mount; do
    run fd "$opt"
    run fd fd/mnt -depth "$opt"
    run fd -mindepth 1 "$opt" -type f
done
run fd -ls
run fd -maxdepth 0 -printf '[%5Z]\n'
for action in -fls -fprint -fprint0; do
    run fd "$action" /dev/full
done
run fd -fprintf /dev/full '%p\n'
run fd -fprintf /dev/full '%10000p'
run fd -fprintf /dev/full '%p\c'
run fd -false -fprint /dev/full
find fd >/dev/full
echo "full $?"
find fd >&-
echo "closed $?"
find fd -print0 >&-
echo "closed print0 $?"
set -o pipefail
find fd -printf '%100000p' | head -c 1 >/dev/null
echo "broken pipe $?"
run fd -maxdepth 0
CASES
/usr/bin/bash cases >expected 2>&1
"$candidate" cases >actual 2>&1
diff -u expected actual
tty_cases() {
    script -qec "$1 -c 'find fd -name a/b; find fd -nowarn -name a/b; find fd -true -maxdepth 0'" /dev/null
}
tty_cases /usr/bin/bash >expected
tty_cases "$candidate" >actual
diff -u expected actual
