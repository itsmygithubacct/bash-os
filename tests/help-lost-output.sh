#!/bin/bash
# SPDX-License-Identifier: MIT
# Every command says so, by its status, when the text of its --help was lost on
# a full disk. Left out are those whose program in Debian does not look either.
#
# usage: help-lost-output.sh BASH
export shell=$(realpath "$1")
quiet=' cpio isutf8 man passwd pv select-editor zstdless apt apt-cdrom apt-get apt-mark'
quiet+=' cvtsudoers dialog ethtool gdisk gencat gpg gpgv iconvconfig ldconfig localedef login'
quiet+=' lptest sar sgdisk strace telnet wg whiptail addr2line c++filt nm objcopy readelf shasum size strings strip '
# These do their work whatever stands behind them, or end the shell or the system.
never=' locale-gen exit logout exec return reboot halt poweroff shutdown init telinit'
never+=' switch_root pivot_root '
export d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
try() {
  local n
  mkdir "$d/in-$1" && cd "$d/in-$1" || return
  export HOME=$PWD
  n=$(timeout -k 2 20 "$shell" --norc -c "$1 --help" 2>/dev/null </dev/null | wc -c)
  ((n)) || return 0
  timeout -k 2 20 "$shell" --norc -c "$1 --help >/dev/full" >/dev/null 2>&1 </dev/null
  echo "$1 $?"
}
export -f try
"$shell" --norc -c enable | while read -r _ name; do
  [[ $never == *" $name "* ]] || printf '%s\0' "$name"
done | xargs -0 -P 4 -I{} bash -c 'try "$1"' - {} >"$d/said"
bad=0 seen=0
while read -r name status; do
  ((seen += 1))
  [[ $status != 0 || $quiet == *" $name "* ]] || { echo "FAIL $name --help >/dev/full: status 0"; ((bad += 1)); }
done < <(sort "$d/said")
((seen > 100)) || { echo "FAIL only $seen commands have a help"; bad=1; }
echo "help-lost-output: $((seen - bad)) passed, $bad failed"
exit $((bad > 0))
