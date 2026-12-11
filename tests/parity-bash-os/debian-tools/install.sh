#!/bin/sh
# Lay command paths into an image root. Does not replace /bin/bash-os.
# Usage: install.sh ROOT [BINDIR]
set -eu
root=${1-}
tools=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
bindir=${2:-$tools/bin}

mkdir -p "$root/bin" "$root/usr/bin" "$root/usr/lib/bash-os" \
    "$root/usr/lib/x86_64-linux-gnu" "$root/opt/bash-reference/bin" \
    "$root/usr/share/dpkg/sh"

cp -f "$tools/exec-builtin.sh" "$root/usr/lib/bash-os/exec-builtin"
cp -f "$tools/dd-wrapper.sh" "$root/usr/lib/bash-os/dd-wrapper"
cp -f "$tools/dd-as-command.sh" "$root/usr/lib/bash-os/dd-as-command.sh"
cp -f "$bindir/dd-status-fix" "$root/usr/lib/bash-os/dd-status-fix"
chmod 755 "$root/usr/lib/bash-os/exec-builtin" \
    "$root/usr/lib/bash-os/dd-wrapper" \
    "$root/usr/lib/bash-os/dd-status-fix"
chmod 644 "$root/usr/lib/bash-os/dd-as-command.sh"

for name in cat grep sed awk gzip; do
    ln -sfn /usr/lib/bash-os/exec-builtin "$root/usr/bin/$name"
    ln -sfn /usr/lib/bash-os/exec-builtin "$root/bin/$name"
done
ln -sfn /usr/lib/bash-os/dd-wrapper "$root/usr/bin/dd"
ln -sfn /usr/lib/bash-os/dd-wrapper "$root/bin/dd"
ln -sfn /bin/bash-os "$root/usr/bin/bash"
ln -sfn /bin/bash-os "$root/usr/bin/sh"
ln -sfn /bin/bash-os "$root/opt/bash-reference/bin/bash"

if [ -e "$root/usr/bin/getopt" ]; then
    ln -sfn /usr/bin/getopt "$root/bin/getopt"
    chmod 755 "$root/usr/bin/getopt"
fi
if [ -e "$root/usr/bin/bzip2" ]; then
    ln -sfn /usr/bin/bzip2 "$root/bin/bzip2"
    chmod 755 "$root/usr/bin/bzip2"
fi
if [ -e "$root/usr/bin/zdiff" ]; then
    chmod 755 "$root/usr/bin/zdiff"
fi
if [ -f "$root/usr/lib/x86_64-linux-gnu/libbz2.so.1.0.4" ]; then
    ln -sfn libbz2.so.1.0.4 "$root/usr/lib/x86_64-linux-gnu/libbz2.so.1.0"
    ln -sfn libbz2.so.1.0.4 "$root/usr/lib/x86_64-linux-gnu/libbz2.so.1"
fi
if [ -f "$root/usr/share/dpkg/sh/dpkg-error.sh" ]; then
    chmod 644 "$root/usr/share/dpkg/sh/dpkg-error.sh"
fi
