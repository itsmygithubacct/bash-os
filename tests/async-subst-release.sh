#!/usr/bin/env bash
# A background command whose words hold a command, process or function
# substitution must not keep the shell waiting (r99-a3-005): bash expands a
# background command's words in the forked child, so the shell goes on at
# once, as bash 5.2 does. Each substitution below waits for a gate file that
# the script creates only after the `&`; a shell held until the substitution
# ends would create it too late, and the substitution reports "late" after
# about 10 seconds (bounded, so a failing run leaves nothing behind).
# Usage: tests/async-subst-release.sh BASH
set -u
BASH_UNDER_TEST=$(realpath "${1:-out/bash}") || exit 1
# External programs: bash-os may run its own cat, true and sleep as builtins,
# and a builtin releases the handshake on its own.
CAT=$(PATH=/usr/bin:/bin type -P cat) TRUE=$(PATH=/usr/bin:/bin type -P true)
SLEEP=$(PATH=/usr/bin:/bin type -P sleep)
[[ -n $CAT && -n $TRUE && -n $SLEEP ]] || { echo 'not ok: no external cat/true/sleep'; exit 1; }
export CAT TRUE SLEEP
d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
fail=0
# gate NAME: wait up to ~10 s for file NAME, then print ok or late.
prelude='gate() { local n=0; until [[ -e $1 ]]; do (( ++n > 200 )) && { echo late; return; }; "$SLEEP" 0.05; done; echo ok; }'
run() {
    local name=$1 script=$2 out
    rm -rf "$d"/*
    if out=$(cd "$d" && timeout 60 "$BASH_UNDER_TEST" -c "$prelude
$script" 2>&1) && [[ $out == ok ]]; then
        printf 'ok %s\n' "$name"
    else
        printf 'not ok %s: [%s]\n' "$name" "$out"; fail=1
    fi
}

run 'cmd <(...) & does not wait for the process substitution' '
"$CAT" <(gate g) > got & : > g; wait
echo "$(< got)"'

run 'cmd $(...) & does not wait for the command substitution' '
"$CAT" "$(gate g > got; echo /dev/null)" & : > g; wait
echo "$(< got)"'

run 'cmd >(...) & does not wait for the process substitution' '
"$TRUE" >(gate g > got) & : > g; wait
until [[ -s got ]]; do "$SLEEP" 0.05; done; echo "$(< got)"'

run 'cmd ${ ...; } & does not wait for the function substitution' '
"$CAT" "${ gate g > got; echo /dev/null; }" & : > g; wait
echo "$(< got)"'

run 'cmd < "$(...)" & does not wait for a redirection word substitution' '
"$CAT" < "$(gate g > got; echo /dev/null)" & : > g; wait
echo "$(< got)"'

# Three workers all wait for one gate: they can only finish if all three
# were started before the gate exists, that is, in parallel.
run 'three cmd <(...) & workers run in parallel' '
for i in 1 2 3; do "$CAT" <(gate g) > "out$i" & done
: > g; wait
[[ $(cat out1 out2 out3) == $'"'"'ok\nok\nok'"'"' ]] && echo ok || cat out1 out2 out3'

# A builtin keeps its own fast path.
run 'builtin echo "$(...)" & does not wait either' '
echo "$(gate g)" > got & : > g; wait
echo "$(< got)"'

# Expansions still happen in the child, not in the shell.
run 'expansions stay in the child' '
"$TRUE" "${v:=set}" "$(:)" <(:) & wait
[[ -z ${v-} ]] && echo ok || echo "v=$v"'

# Without a substitution the handshake still holds: $! has exec'"'"'d.
run 'plain background command has exec'"'"'d before $! is used' '
"$SLEEP" 5 > /dev/null & p=$!
c=$(< /proc/$p/comm); kill "$p"; wait "$p" 2>/dev/null
[[ $c == "${SLEEP##*/}" ]] && echo ok || echo "comm=$c"'

exit "$fail"
