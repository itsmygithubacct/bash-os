#!/bin/bash
# Disposable test VM only. This replaces the locale archive and configuration.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(< /sys/block/sda/size) == 1048576 && $(< /sys/block/sdb/size) == 1048576 &&
   -b /dev/vda && $(< /sys/block/vda/size) == 16777216 ]] || exit 77
ulimit -v 4000000 -t 60
export LC_ALL=C
work=$(mktemp -d)
cd "$work"
cat >exercise <<'SCRIPT'
set -eu
exec 2>&1
printf '%s\n' '# fixture' 'en_US.UTF-8 UTF-8' 'xx_ZZ UTF-8' >/etc/locale.gen
locale-gen
localedef --list-archive
validlocale en_US.UTF-8
locale-gen --keep-existing
update-locale --reset LANG=C
cat /etc/locale.conf
update-locale LANG=C.UTF-8
cat /etc/locale.conf
update-locale LANG=xx_ZZ || echo "status $?"
cat /etc/locale.conf
SCRIPT
for side in reference builtin; do
    printf '# fixture\nLANG=C\n' >/etc/locale.conf
    shell=/usr/bin/bash
    if [[ $side == builtin ]]; then shell=/root/bash; fi
    timeout 60 "$shell" exercise >"$side"
done
diff -u reference builtin
cat builtin
