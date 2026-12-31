#!/bin/bash
# SPDX-License-Identifier: MIT
# A recording or a report that could not be written, because the disk is full,
# is an error: by its message, and by the status that Debian's program has.
#
# usage: lost-output.sh BASH
shell=$(realpath "$1")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1
export LC_ALL=C HOME=$d SHELL=$shell
passed=0 failed=0
# try STATUS MESSAGE COMMAND: MESSAGE is a pattern for standard error, '' for none
try() {
  local said status
  said=$(timeout -k 2 30 "$shell" --norc -c "$3" 2>&1 >/dev/null </dev/null)
  status=$?
  if [[ $status == "$1" && $said == $2 ]]; then ((passed += 1))
  else
    echo "FAIL $3: status $status, expected $1; it said: ${said:0:300}"
    ((failed += 1))
  fi
}
full='No space left on device'
lost="script: write failed: /dev/full: $full"
seq 30000 >long

for how in -qc -fqc; do
  try 0 "$lost" "script $how 'echo a' /dev/full"
  try 0 "$lost" "script $how 'cat long' /dev/full"
  try 0 "$lost" "script $how 'echo a; sleep .1; echo b' -T /dev/full -O kept"
  [[ $(<kept) == *a*b* ]] || { echo 'FAIL script: the recording beside a lost timing file'; ((failed += 1)); }
done
try 7 "$lost" 'script -qec "cat long; exit 7" /dev/full'
for how in '' -f; do
  try 1 "$lost" "script record $how -Q -c 'cat long' -O /dev/full"
  try 1 "$lost" "script record $how -Q -c 'echo a' -O kept -T /dev/full"
done
try 0 '' 'script -qc "cat long" kept'
[[ $(grep -c '^[0-9]' kept) == 30000 ]] || { echo 'FAIL script: a recording on a disk with room'; ((failed += 1)); }

for report in 'iostat -c' 'iostat -c -o JSON' mpstat 'pidstat -p SELF' 'pidstat -e false' 'sar 0' cifsiostat; do
  try 6 "*stdout: $full" "$report >/dev/full"
  try 6 "*stdout: Bad file descriptor" "$report >&-"
done
for quiet in 'iostat -V' 'mpstat -V' 'pidstat -V' 'sar -V' 'cifsiostat -V' 'tapestat -V' 'iostat -c' mpstat cifsiostat; do
  [[ $quiet == *-V ]] && quiet+=' >/dev/full'
  try 0 '' "$quiet"
done

for how in -v -n; do
  rm -f one two
  : >one
  try 1 "Unable to flush stdout: $full" "rename $how s/one/two/ one >/dev/full"
  [[ $how == -n && -e one || $how == -v && -e two ]] || { echo "FAIL rename $how: the file"; ((failed += 1)); }
done
try 0 '' 'rename s/one/three/ one >/dev/full'
try 1 '*arping: write error*' 'arping -V >/dev/full'
try 1 '*mkfs: write error*' 'mkfs -V >/dev/full'

echo "lost-output: $passed passed, $failed failed"
exit $((failed > 0))
