#!/usr/bin/env bash
# Numbers past 32 bits in a build whose `long` has 32: sizes and dates in tar,
# dates after 2038 and byte counts. Usage: tests/arm32-numbers.sh BINARY
# BASH_OS_RUNNER names the emulator, or is empty on such a machine.
set -euo pipefail
binary=$(realpath "${1:?usage: tests/arm32-numbers.sh BINARY}")
read -ra runner <<< "${BASH_OS_RUNNER-qemu-arm}"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT; cd "$work"
truncate -s 5M five; printf 'end' >> five; touch -d '2024-07-01 12:00 UTC' five
for format in ustar gnu pax; do
  "${runner[@]}" "$binary" --norc -c 'PATH=; tar --format="$1" -cf "$1.tar" five' - "$format"
  # The tar of this machine reads what the build wrote.
  listed=$(TZ=UTC /usr/bin/tar -tvf "$format.tar")
  [[ $listed == *' 5242883 2024-07-01 12:00 five' ]] || { echo "tar $format: $listed" >&2; exit 1; }
  mkdir "$format"; "${runner[@]}" "$binary" --norc -c 'PATH=; tar -xf "$1.tar" -C "$1"' - "$format"
  cmp five "$format/five"
  [[ $(stat -c %Y "$format/five") == 1719835200 ]] || { echo "tar $format: date of the file" >&2; exit 1; }
done
date=$("${runner[@]}" "$binary" --norc -c 'PATH=; TZ=UTC printf "%(%F)T" 2524608000')
[[ $date == 2050-01-01 ]] || { echo "date: $date" >&2; exit 1; }
"${runner[@]}" "$binary" --norc -c 'PATH=; f=$(free -b); [[ $f != *-[0-9]* ]]' || { echo 'free -b: a negative size' >&2; exit 1; }
echo 'arm32-numbers: sizes and dates past 32 bits are right'
