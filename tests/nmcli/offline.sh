#!/bin/bash
# SPDX-License-Identifier: MIT
# offline.sh BASH [NMCLI]: nmcli --offline of BASH against the recording, and
# with the path of a real nmcli 1.52 against that as well. With only a NMCLI
# (BASH is -) the recording is printed.
here=$(cd "$(dirname "$0")" && pwd) bash=$1 real=$2
dir=$(mktemp -d) || exit 1
trap 'rm -rf "$dir"' EXIT
if [ -n "$real" ]; then
  mkdir "$dir/bin"; ln -s "$real" "$dir/bin/nmcli"
  PATH=$dir/bin:$PATH bash "$here/offline-cases.sh" >"$dir/real"
  [ "$bash" != - ] || { cat "$dir/real"; exit; }
fi
"$bash" "$here/offline-cases.sh" >"$dir/ours"
status=0
diff "$here/offline.expected" "$dir/ours" || status=1
[ -z "$real" ] || diff "$dir/real" "$dir/ours" || status=1
[ $status = 0 ] && echo "$(grep -c '^===' "$dir/ours") command lines"
exit $status
