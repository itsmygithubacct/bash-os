#!/usr/bin/env bash
# Run against a full-profile Bash-OS binary with wc compiled in.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
bx=$(realpath "${1:-$root/out/bash}")
[[ -x $bx ]]
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir "$d/private" "$d/bin" "$d/empty"
ln -s "$bx" "$d/bash"
ln -s "$bx" "$d/sh"
ln -s "$bx" "$d/dash"
printf '#!/bin/sh\nprintf "fixture %%s\\n" "$1"\n' > "$d/private/wc"
# Model /bin/wc's fresh Bash interpreter and builtin dispatch.
printf '#!%s\nbuiltin wc "$@"\n' "$d/bash" > "$d/bin/wc"
chmod +x "$d/private/wc" "$d/bin/wc"

cat > "$d/check" <<'CHECK'
set -eu
trap 'echo "path-loadable: failed at line $LINENO" >&2' ERR
d=$1
export PATH="$d/private:$d/bin"
[[ $(type -t printf) == builtin && $(type -t wc) == file ]]
[[ $(command -v wc) == "$d/private/wc" && -x $(command -v wc) ]]
[[ $(builtin wc -w <<< 'two words') -eq 2 ]]
[[ $(type -P wc) == "$d/private/wc" ]]
wc one > "$d/out"
[[ $(<"$d/out") == 'fixture one' ]]
[[ $(hash -t wc) == "$d/private/wc" ]]
command wc two > "$d/out"
[[ $(<"$d/out") == 'fixture two' ]]
enable -n wc
PATH="$d/bin"
[[ $(command -v wc) == "$d/bin/wc" && $(wc -w <<< 'two words') -eq 2 ]]
PATH="$d/empty"
if command -v wc || type -P wc; then exit 1; fi
if wc 2>/dev/null; then exit 1; else [[ $? == 127 ]]; fi
enable wc
PATH=/usr/bin:/bin
[[ $(command -v wc) == wc && $(wc -w <<< 'two words') -eq 2 ]]
CHECK

BASH_ENV= "$d/bash" "$d/check" "$d"
for shell in sh dash; do
    PATH="$d/private:$d/bin" "$d/$shell" -c '
        test "$(command -v wc)" = "$1/private/wc" &&
        test "$(wc three)" = "fixture three"
    ' _ "$d"
done
echo 'path-loadable: PASS (bash, sh, dash)'
