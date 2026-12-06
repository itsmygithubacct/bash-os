#!/usr/bin/env bash
# tests/strings-wide.sh [BINARY]
# r85-a2-004: strings -e l/b/L/B find 16- and 32-bit strings at any byte
# offset, resynchronising one byte past a non-graphic unit as binutils does.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "strings-wide: missing binary $BX"; exit 1; }
d=$(mktemp -d "${TMPDIR:-/tmp}/strings-wide.XXXXXX"); trap 'rm -rf "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
B(){ "$BX" --norc -c 'PATH=; "$@"' _ "$@"; }

t=$(B type -t strings 2>/dev/null) || t=
[[ $t == builtin ]] || { echo "strings-wide: SKIP (strings is not a builtin)"; exit 0; }

# "Hello wide" as UTF-16LE/BE and "Thirty" as UTF-32LE/BE, after prefixes of
# every length up to the unit size.
le16='H\0e\0l\0l\0o\0 \0w\0i\0d\0e\0'
be16='\0H\0e\0l\0l\0o\0 \0w\0i\0d\0e'
le32='T\0\0\0h\0\0\0i\0\0\0r\0\0\0t\0\0\0y\0\0\0'
be32='\0\0\0T\0\0\0h\0\0\0i\0\0\0r\0\0\0t\0\0\0y'
check(){ # enc prefix body want-text want-offset
  printf "$2$3"'\0\0\0\0\001' > "$d/f"
  local got
  got=$(B strings -e "$1" "$d/f"); [[ $got == "$4" ]] \
    && ok "-e $1 after prefix '$2'" || no "-e $1 prefix '$2': got '$got' want '$4'"
  got=$(B strings -t d -e "$1" "$d/f"); [[ $got == "$5 $4" ]] \
    && ok "-t d -e $1 after prefix '$2'" || no "-t d -e $1 prefix '$2': got '$got' want '$5 $4'"
}
check l '' "$le16" 'Hello wide' '      0'
check l '\001' "$le16" 'Hello wide' '      1'
check l '\001\002' "$le16" 'Hello wide' '      2'
check b '\001' "$be16" 'Hello wide' '      1'
check L '\001\002\003' "$le32" 'Thirty' '      3'
check L '\001' "$le32" 'Thirty' '      1'
check B '\001\002' "$be32" 'Thirty' '      2'
check B '\001\002\003\004' "$be32" 'Thirty' '      4'

# Agree with binutils on a mixed buffer when the host has it.
if [[ -x /usr/bin/strings ]] && /usr/bin/strings --version 2>/dev/null | grep -q 'GNU strings'; then
  printf '\001'"$le16"'\002\003'"$le16"'xx\0A\0B\0C\0D\0\0\377'"$le16" > "$d/mix"
  printf '\001\002\003'"$le32"'\0'"$le32"'\001\002'"$be32" > "$d/mix32"
  for spec in "l mix" "b mix" "L mix32" "B mix32"; do
    set -- $spec
    want=$(/usr/bin/strings -t x -n 3 -e "$1" "$d/$2"); got=$(B strings -t x -n 3 -e "$1" "$d/$2")
    [[ $got == "$want" ]] && ok "-e $1 $2 matches binutils" || no "-e $1 $2: got '$got' want '$want'"
  done
fi

echo "strings-wide: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
