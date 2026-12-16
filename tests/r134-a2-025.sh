#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# tests/r134-a2-025.sh [BINARY]
# One regular expression engine everywhere: bracket ranges with a multibyte
# endpoint are refused in C.UTF-8 by grep, sed and [[ =~ ]] (r134-a2-025),
# [[ =~ ]] takes [.x.] and [=x=] (r134-a2-026), and gawk's dialect, which has
# its own engine, takes the range. The static build does not use the C
# library's matcher, so run this for both builds.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=${1:-$HERE/out/bash}
[[ -x $BX ]] || { printf 'r134-a2-025: missing %s\n' "$BX" >&2; exit 1; }
d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
cat > "$d/run" <<'EOF'
export LC_ALL=C.UTF-8
m() { [[ $1 =~ $2 ]] 2>/dev/null; local st=$?; printf '%s =~ %s: %s' "$1" "$2" $st; (( st )) || printf ' <%s>' "${BASH_REMATCH[@]}"; echo; }
for re in '^[[.a.]]$' '^[[=e=]]$' '[[.a.]-c]+' '[[.hyphen.]]' '[à-ü]' '[a-é]' '[é]' '[^é]' \
    '\<b\>' '\bb' '\w+' '(a.)\1' '\`a' 'a**' '*a' '(^|x)b' 'a{1,x}' 'a{2,1}' '[[:foo:]]' '(a|ab)(c|bcd)(d*)'; do
    for s in a e é 'a b' ababab abcd; do m "$s" "$re"; done
done
for re in '[[.hyphen.]]' '[à-ü]' '[' '(a' 'a{2,1}' '[[:foo:]]' 'a\' 'a{99999}' '(a)\2' '[z-a]'; do
    ([[ a =~ $re ]]) 2>&1 | sed 's/^.*: //'
done
t() { local rc=0; "$@" 2>&1 || rc=$?; echo "rc=$rc"; }
for re in '[à-ü]' '[a-é]' '[é]' '[[=é=]]' 'a\)' '^*a'; do
    printf 'é\na\n' > "$D/in"
    t grep "$re" "$D/in"; t grep -E "$re" "$D/in"; t sed -n "/$re/p" "$D/in"; t sed -nE "s/$re/X/p" "$D/in"
done
BASHOS_AWK_DIALECT=gawk t awk '/[à-ü]/' "$D/in"
t awk 'BEGIN { print match("é", /.$/), "é" ~ /^..$/ }'
EOF
D=$d "$BX" "$d/run" > "$d/got" 2>&1
if diff "$HERE/tests/r134-a2-025.out" "$d/got"; then echo 'r134-a2-025: ok'; else echo 'r134-a2-025: differs' >&2; exit 1; fi
