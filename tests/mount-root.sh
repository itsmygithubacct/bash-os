#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# mount's listing resolves a /dev/root source as util-linux does. A tmpfs
# named /dev/root in a private namespace has no device number to go by, so the
# root= option decides; the kernel command line is replaced there too.
#
#   tests/mount-root.sh BASH-OS-BINARY
set -uo pipefail
bin=$(realpath "${1:?usage: $0 BASH-OS-BINARY}")
unshare -rm true 2>/dev/null || { echo 'SKIP: unprivileged user namespaces unavailable'; exit 0; }
ul=$(PATH=/usr/bin:/bin command -v mount) || { echo 'SKIP: no util-linux mount'; exit 0; }
# Where the machine has a /dev/root of its own, it names that device, whatever
# the command line says: then only the two listings are compared.
own=; [[ -e /dev/root || -L /dev/root ]] && own=1
work=$(mktemp -d) && trap 'rm -rf "$work"' EXIT
mkdir "$work/one" "$work/two"
export work ul bin
pass=0 fail=0
check() {
  local name=$1 want=$2 got
  printf '%s\n' "$3" > "$work/cmdline"
  got=$(unshare -rm bash -c '
    mount --bind "$work/cmdline" /proc/cmdline || exit 9
    "$ul" -i -t tmpfs /dev/root "$work/one" && "$ul" -i -t tmpfs /dev/root "$work/two" || exit 9
    pick() { grep -F " on $work/" | sed "s/ type .*//"; }
    reference=$("$ul" | pick); ours=$("$bin" --noprofile --norc -c "bashmount -l" | pick)
    [[ $ours == "$reference" ]] || printf "differs from util-linux:\n%s\n" "$reference"
    printf "%s\n" "$ours"') || { echo "SKIP: cannot prepare the namespace ($?)"; exit 0; }
  if [[ $got == "$want on $work/one"$'\n'"$want on $work/two" ]] ||
     [[ $own && $got == *" on $work/one"$'\n'*" on $work/two" && $got != differs* ]]; then
    pass=$((pass+1))
  else
    fail=$((fail+1)); printf 'FAIL %s\n%s\n' "$name" "$got"
  fi
}
check 'root=PATH' /dev/null 'quiet root=/dev/null ro'
check 'first root= wins' /dev/null 'root=/dev/null root=/dev/zero'
check 'missing device kept as named' /dev/nosuch 'root=/dev/nosuch'
check 'unresolvable tag' /dev/root 'root=UUID=00000000-none'
check 'no root=' /dev/root 'quiet'
echo "mount-root: $pass passed, $fail failed"
((fail == 0))
