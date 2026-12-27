#!/bin/bash
# VM ONLY. Creates packages and changes the VM's live dpkg database.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 && $(cat /sys/block/sdb/size) == 1048576 &&
   $(lsblk -ndo SERIAL /dev/sda) == SCRATCHA && $(lsblk -ndo SERIAL /dev/sdb) == SCRATCHB ]] ||
    { echo "Requires disposable test VM" >&2; exit 1; }
ulimit -v 4000000 -t 60
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
work=$(mktemp -d)
chmod 755 "$work"
cd "$work"
mkdir repo lists cache none repo-pkg repo-pkg/DEBIAN repo-pkg/usr repo-pkg/usr/share
pkg=bos-apt-fixture
echo fixture >repo-pkg/usr/share/$pkg
cat >repo-pkg/DEBIAN/control <<END
Package: $pkg
Version: 1.0
Architecture: all
Maintainer: Test
Description: apt test package
END
dpkg-deb --build repo-pkg repo/test.deb
{
    cat repo-pkg/DEBIAN/control
    echo "Filename: ./test.deb"
    echo "Size: $(stat -c %s repo/test.deb)"
    echo "SHA256: $(sha256sum repo/test.deb | cut -d' ' -f1)"
    echo
} >repo/Packages
export APT_CONFIG=$work/apt.conf
cat >apt.conf <<END
Dir::Etc::sourcelist "$work/src.list";
Dir::Etc::sourceparts "$work/none";
Dir::State::lists "$work/lists";
Dir::Cache "$work/cache";
Dir::State::extended_states "$work/states";
Acquire::Languages "none";
APT::Color "false";
END
echo "deb [trusted=yes] file:$work/repo ./" >src.list
run() {
    if [[ $side == ref ]]; then timeout 30 "$@"
    else timeout 30 /root/bash -c '"$@"' _ "$@"
    fi
}
compare() {
    echo "== $*"
    for side in ref os; do
        rc=0
        run "$@" >"$side.log" 2>&1 || rc=$?
        echo "rc=$rc" >>"$side.log"
    done
    if ! diff -u ref.log os.log; then differences=$((differences+1)); fi
    comparisons=$((comparisons+1))
}
for side in ref os; do
    run apt-get -qq update
    run apt-get -s install "$pkg"
    test ! -e /usr/share/$pkg
    run apt-get --print-uris download "$pkg"
    run apt-get -qq download "$pkg"
    cmp repo/test.deb "${pkg}_1.0_all.deb"
    rm "${pkg}_1.0_all.deb"
    run apt-get -qy install "$pkg"
    test "$(cat /usr/share/$pkg)" = fixture
    run apt-mark auto "$pkg"
    run apt-mark showauto "$pkg" | grep -Fx "$pkg"
    run apt-mark manual "$pkg"
    run apt-mark hold "$pkg"
    run apt-mark showhold "$pkg" | grep -Fx "$pkg"
    run apt-mark unhold "$pkg"
    run apt-get -s remove "$pkg"
    if printf 'n\n' | run apt-get remove "$pkg"; then exit 1; fi
    test -f /usr/share/$pkg
    run apt-get -qy remove "$pkg"
    test ! -e /usr/share/$pkg
done
comparisons=0 differences=0
compare apt-get --print-uris update
compare apt-get --print-uris install "$pkg"
compare apt-get -s install "$pkg"
compare apt-get -s remove "$pkg"
compare apt-get -s install
compare apt-get -qqs install "$pkg"
compare apt-get -s install bos-absent
compare apt-get -s install "$pkg=9"
compare apt-get -s upgrade
compare apt-get -s check
compare apt-get -s update
compare apt-get -s download "$pkg"
compare apt-get download
compare apt-get --print-uris download "$pkg"
compare apt-get --print-uris download bos-absent
compare apt -s install "$pkg"
compare apt -s remove "$pkg"
compare apt list "$pkg"
compare apt show "$pkg"
compare apt search "$pkg"
compare apt policy "$pkg"
compare apt-mark showmanual "$pkg"
compare apt-mark -s auto "$pkg"
compare apt-mark -s hold "$pkg"
compare apt-mark -s manual bos-absent
compare apt-get update extra
compare apt-get -s check extra
compare apt-get -s clean
compare apt-get -s distclean
compare apt-get -s autoclean
compare apt-get -s autoremove
compare apt-get -s dist-upgrade
compare apt-get -s install bash
compare apt-get -s reinstall bash
compare apt-get -s remove bash
compare apt-get -s remove --no-remove bash
compare apt-get -s install "$pkg+"
compare apt-get -s install "$pkg-"
compare apt-get --dry-run install "$pkg"
compare apt-get --simulate --only-upgrade install "$pkg"
compare apt-get --no-install-recommends -s install "$pkg"
compare apt-get -sV install "$pkg"
compare apt-get --print-uris download bash
compare apt-get --print-uris download "$pkg=9"
compare apt-get --print-uris -qq install "$pkg"
compare apt-mark -s auto bash
compare apt-mark -s manual bash
compare apt-mark -s unhold bash
compare apt-mark -s hold bash
compare apt-mark -s install bash
compare apt-mark -s remove bash
compare apt-mark -s purge bash
compare apt-mark -s auto
compare apt-mark -s hold bos-absent
compare apt-cdrom ident
compare apt-cdrom -m -n add
compare apt-cdrom --no-mount -d /nonexistent ident
compare apt-get -s --no-upgrade install bash
compare apt-mark --dry-run hold bash
compare apt -qqs install "$pkg"
# Check noninteractive output through a pipe and an actual pseudo-terminal.
for side in ref os; do
    run apt-get -qqs install "$pkg" | cat >"$side.pipe"
done
diff -u ref.pipe os.pipe
timeout 20 script -qec "apt-get -qqs install $pkg" /dev/null >ref.tty
timeout 20 script -qec "/root/bash -c 'apt-get -qqs install $pkg'" /dev/null >os.tty
diff -u ref.tty os.tty
echo "$comparisons comparisons, $differences differences"
# Corruption and loss of trust must both stop installation.
cp repo/test.deb backup
echo bad >>repo/test.deb
for side in ref os; do
    if run apt-get -qy install "$pkg"; then exit 1; fi
    test ! -e /usr/share/$pkg
done
mv backup repo/test.deb
echo "deb file:$work/repo ./" >src.list
for side in ref os; do
    if run apt-get -qq update; then exit 1; fi
    if run apt-get -qy install "$pkg"; then exit 1; fi
    test ! -e /usr/share/$pkg
done
# Exercise both supported signature formats when the VM includes a signer.
if command -v gpg >/dev/null; then
    export GNUPGHOME=$work/keys
    mkdir -m700 "$GNUPGHOME"
    gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key 'Fixture' ed25519 sign 0
    gpg --export >fixture.gpg
    echo "deb [signed-by=$work/fixture.gpg] file:$work/repo ./" >src.list
    {
        echo "Date: $(date -Ru)"
        echo SHA256:
        echo " $(sha256sum repo/Packages | cut -d' ' -f1) $(stat -c %s repo/Packages) Packages"
    } >repo/Release
    gpg --batch --armor --detach-sign -o repo/Release.gpg repo/Release
    for form in detached clear; do
        if [[ $form == clear ]]; then
            gpg --batch --clearsign -o repo/InRelease repo/Release
        fi
        for side in ref os; do
            run apt-get -qq update
            run apt-get -qq download "$pkg"
            cmp repo/test.deb "${pkg}_1.0_all.deb"
            rm "${pkg}_1.0_all.deb"
        done
    done
    for side in ref os; do
        run apt-get -qqy install "$pkg"
        test "$(cat /usr/share/$pkg)" = fixture
        run apt-get -qqy purge "$pkg"
        test ! -e /usr/share/$pkg
    done
    mkdir badsig
    cp repo/InRelease original
    sed -i 's/^Date:/Modified:/' repo/InRelease
    for side in ref os; do
        if run apt-get -o Dir::State::lists="$work/badsig" -qq update; then exit 1; fi
    done
    mv original repo/InRelease
    echo tampered >>repo/Packages
    mkdir fresh
    for side in ref os; do
        if run apt-get -o Dir::State::lists="$work/fresh" -qq update; then exit 1; fi
    done
fi
