#!/bin/bash
# Exercise only private accounting files. Run with a full bash-os build.
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
record() {
    builtin utmp login -u "$d/utmp" -w "$d/wtmp" -l "$d/lastlog" "$1" "$2"
}
record first ssh/101
record second ssh/102
size=$(wc -c <"$d/utmp")
builtin utmp logout -u "$d/utmp" -w "$d/wtmp" ssh/102
remaining=$(builtin who "$d/utmp")
[[ $remaining == *first* && $remaining != *second* ]]
record third ssh/103
current=$(builtin who "$d/utmp")
[[ $current == *first* && $current == *third* ]]
[[ $(wc -c <"$d/utmp") == "$size" ]]
echo PASS
