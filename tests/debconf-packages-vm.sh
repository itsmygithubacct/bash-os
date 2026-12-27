#!/bin/bash
# Only for the disposable Debian VM. This reconfigures installed packages and
# changes the system debconf database. Run with the candidate as /root/bash.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname &&
   $(lsblk -bdno SIZE,SERIAL /dev/sda /dev/sdb | sort) == $'536870912 SCRATCHA\n536870912 SCRATCHB'  ]] || exit 77
# Run once per fresh VM, with "reference" or "candidate". Compare stdout.
case ${1-} in
    reference) sh=/bin/bash ;;
    candidate) sh=/root/bash ;;
    *) exit 2 ;;
esac
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
work=$(mktemp -d)
cd "$work"
for config in /var/lib/dpkg/info/*.config; do
    name=${config##*/}
    name=${name%.config}
    [[ $(dpkg-query -W -f='${db:Status-Status}' "$name") == installed ]] || continue
    rc=0
    timeout 90 "$sh" -c 'dpkg-reconfigure -f noninteractive "$1"' _ "$name" </dev/null >"$work/output" 2>&1 || rc=$?
    printf '%s %d ' "$name" "$rc"
    sha256sum "$work/output" | cut -d' ' -f1
    if [[ $name == tzdata ]]; then
        sed -E 's/^((Local time|Universal Time) is now: +).*/\1<time>/' "$work/output" | sha256sum
    fi
    for file in config passwords templates; do
        printf '%s ' "$file"
        sha256sum "/var/cache/debconf/$file.dat" | cut -d' ' -f1
    done
    # ucf records the fresh path from mktemp when sshd_config is checked.
    # Keep the byte-for-byte hash above as well as this comparison.
    sed -E '/^Name: ucf\/changeprompt_threeway$/,/^$/s|^ NEW = /tmp/tmp\.[[:alnum:]]{10}$| NEW = <temporary>|' /var/cache/debconf/config.dat | sha256sum
    /usr/bin/debconf-show "$name" | LC_ALL=C sort | sha256sum
done
