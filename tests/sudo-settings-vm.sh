#!/bin/bash
# Disposable Debian test VM only. Creates a temporary sudoers drop-in,
# runs commands as root and checks lookup after changing policy settings.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && $(hostname) == localhost &&
   -x /root/bash && -b /dev/sda && -b /dev/sdb && -b /dev/vda &&
   $(cat /sys/block/sda/size) == 1048576 &&
   $(cat /sys/block/sdb/size) == 1048576 &&
   $(findmnt -no SOURCE /) == /dev/vda1 ]] || exit 77
ulimit -v 4000000 -t 60
export LC_ALL=C BOS_FIXTURE=kept
dir=$(mktemp -d)
policy=$(mktemp /etc/sudoers.d/fixtureXXXXXXXX)
trap 'rm -f "$policy"; rm -rf "$dir"' EXIT
chmod 0440 "$policy"
cd "$dir"
count=0 failures=0
compare() {
    local cmd=$1 shell status
    for shell in /bin/bash /root/bash; do
        status=0
        timeout 6 "$shell" -c "$cmd" </dev/null >result 2>&1 || status=$?
        echo "status $status" >>result
        if [[ $shell == /bin/bash ]]; then mv result expected
        elif ! diff -u expected result; then echo "failed $cmd"; ((++failures)); fi
    done
    ((++count))
}
for opts in '-l' '-ll' '-v' '-k' '-K' '-i pwd' '-s pwd' '-E printenv BOS_FIXTURE' \
    '-H printenv HOME' '-P id -G' '-g root id -g' "-u '#1000' id -u" \
    '-D /srv/fixture pwd' '-R / true' '-T 1 true' '-C 4 true' '-n true' \
    '-S true' '-A true' '-b true' 'BOS_FIXTURE=set printenv BOS_FIXTURE' \
    '--preserve-env=BOS_FIXTURE printenv BOS_FIXTURE' 'printenv BOS_FIXTURE' \
    'printenv PATH' 'missing-cmd' '/missing-cmd' 'printenv SUDO_COMMAND'; do
    compare "sudo $opts"
done
compare 'sudo -V | head -1'
printf '#!/bin/sh\necho found\n' >fixture-command
chmod 0755 fixture-command
compare 'PATH=$PWD:/usr/bin sudo fixture-command'
printf 'Defaults secure_path="%s:/bin"\nDefaults env_keep += "BOS_FIXTURE"\n' "$dir" >"$policy"
compare 'sudo fixture-command'
compare 'sudo printenv PATH'
compare 'sudo printenv BOS_FIXTURE'
printf 'Defaults !secure_path, !env_reset\n' >"$policy"
compare 'PATH=$PWD:/bin sudo fixture-command'
compare 'sudo printenv BOS_FIXTURE'
echo "$count cases, $failures differences"
exit "$failures"
