#!/bin/bash
# Lay command paths into an image root. Does not replace /bin/bash-os.
# Usage: install.sh ROOT
set -eu
root=${1-}
tools=$(CDPATH= cd -- "$(dirname "$0")" && pwd)

mkdir -p "$root/bin" "$root/usr/bin" "$root/usr/lib/bash-os" \
    "$root/usr/lib/x86_64-linux-gnu" "$root/opt/bash-reference/bin" \
    "$root/usr/share/dpkg/sh"

cp -f "$tools/exec-builtin.sh" "$root/usr/lib/bash-os/exec-builtin"
chmod 755 "$root/usr/lib/bash-os/exec-builtin"

# sh finds these commands only through PATH, as dash does, and Debian's
# scripts run under sh. Keep any external program already in place.
while IFS='|' read -r name _; do
    [[ -n $name && $name != bash && $name != sh && ! -e $root/usr/bin/$name ]] || continue
    ln -sfn /usr/lib/bash-os/exec-builtin "$root/usr/bin/$name"
    ln -sfn /usr/lib/bash-os/exec-builtin "$root/bin/$name"
done < "$root/usr/share/bash-os/loadables.list"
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
