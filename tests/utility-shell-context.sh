#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
shell=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir bin

got=$("$shell" <<'EOF'
unset LC_ALL
export LANG=C.UTF-8
bytes() {
    local LC_ALL=C
    echo "${#1}"
    printf %s "$1" | wc -m
    LC_ALL=C wc -m <<< "$1"
}
bytes é
LC_ALL=C
printf 'é\n' | sed 's/./x/g'
printf 'é\n' | grep -c '^.$'
export LC_ALL
printf 'é\n' | sed 's/./x/g'
EOF
)
[[ $got == $'2\n1\n3\nx\n1\nxx' ]]

got=$("$shell" <<'EOF'
PATH=$PWD/bin:$PATH
hash cat
printf '#!/bin/sh\necho wrapper\n' > bin/cat
chmod +x bin/cat
echo hi > file
cat file
hash -r
cat file
trap 'echo child' CHLD
date >/dev/null
echo end
EOF
)
[[ $got == $'hi\nwrapper\nchild\nend' ]]
echo 'utility-shell-context: pass'
