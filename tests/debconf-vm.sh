#!/bin/bash
# Only for the disposable Debian VM. This installs a test package and
# changes the system debconf database. Run with the candidate as /root/bash.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname &&
   $(lsblk -bdno SIZE,SERIAL /dev/sda /dev/sdb | sort) == $'536870912 SCRATCHA\n536870912 SCRATCHB'  ]] || exit 77
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
cd "$(mktemp -d)"
mkdir -p sample/DEBIAN
printf 'Package: example-test\nVersion: 1\nArchitecture: all\nDescription: local test\nMaintainer: test\n' >sample/DEBIAN/control
cat >sample/DEBIAN/templates <<'END'
Template: example-test/q
Type: string
Default: default
Description: Value?
END
cat > sample/DEBIAN/config <<'END'
#!/bin/sh
. /usr/share/debconf/confmodule
echo "config $*" >&2
db_get example-test/q
echo "found $RET" >&2
db_set example-test/q updated
db_stop
END
chmod +x sample/DEBIAN/config
dpkg-deb --build sample sample.deb >/dev/null
cat >exercise <<'END'
p() { "$@"; echo "status $?"; }
p dpkg-reconfigure
p dpkg-reconfigure missing-test-package
p dpkg-reconfigure --force missing-test-package
p dpkg-preconfigure
p dpkg-preconfigure /missing-test-package.deb
p dpkg-preconfigure --apt </dev/null
p dpkg-preconfigure "$PWD/sample.deb"
p debconf-show example-test
p debconf-show --listdbs
END
for sh in /bin/bash /root/bash; do
    /usr/bin/debconf-communicate example-test <<< PURGE >/dev/null
    "$sh" exercise >"pre-$(basename "$(dirname "$sh")")" 2>&1
done
diff -u pre-bin pre-root
dpkg -i sample.deb >/dev/null
for sh in /bin/bash /root/bash; do
    "$sh" -c 'dpkg-reconfigure -f noninteractive example-test; echo "status $?"; debconf-show example-test' >"post-$(basename "$(dirname "$sh")")" 2>&1
done
diff -u post-bin post-root
