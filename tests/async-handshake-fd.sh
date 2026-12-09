#!/usr/bin/env bash
# The async exec handshake must never close a user's fd. A background
# command's child holds the handshake's write end until it execs; a
# redirection that dup2s a file onto that fd number, followed by a release
# (a substitution in a later word, a here-string, a FIFO), used to close the
# user's file, so the program saw EBADF or wrote into the wrong file
# (r99-a3-005 review). Each case runs a background command, waits for it,
# and compares what the program wrote and its exit status with bash 5.2's
# results. Runs as is under a stock bash too.
# Usage: tests/async-handshake-fd.sh BASH
set -u
BASH_UNDER_TEST=$(realpath "${1:-out/bash}") || exit 1
# External programs: bash-os may run its own cat and sleep as builtins, and
# a builtin releases the handshake on its own.
SH=$(PATH=/usr/bin:/bin type -P sh) CAT=$(PATH=/usr/bin:/bin type -P cat)
SLEEP=$(PATH=/usr/bin:/bin type -P sleep)
[[ -n $SH && -n $CAT && -n $SLEEP ]] || { echo 'not ok: no external sh/cat/sleep'; exit 1; }
export SH CAT SLEEP
d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
fail=0
# run NAME EXPECTED SCRIPT: the script's output must be EXPECTED.
run() {
    local name=$1 want=$2 script=$3 out
    rm -rf "${d:?}"/*
    out=$(cd "$d" && timeout 20 "$BASH_UNDER_TEST" -c "$script" 2>&1)
    if [[ $out == "$want" ]]; then
        printf 'ok %s\n' "$name"
    else
        printf 'not ok %s: want [%s] got [%s]\n' "$name" "$want" "$out"; fail=1
    fi
}
# The program writes "data" to fd N; the script prints the file and $?.
# sh names fds 0-9 only; above that it writes through /proc/PID/fd/N,
# which fails if N is closed and reaches whatever file N holds.
w() {
    if (( $1 < 10 )); then printf '"$SH" -c '"'"'echo data >&%s'"'"'' "$1"
    else printf '"$SH" -c '"'"'echo data > /proc/$$/fd/%s'"'"'' "$1"; fi
}
show='wait $!; r=$?; echo "$(< log) $r"'

run '4>log <<< "$(...)"' 'data 0' "$(w 4) 4>log <<< \"\$(echo x)\" & $show"
run '4>log 5<"$(...)"' 'data 0' "$(w 4) 4>log 5<\"\$(echo /dev/null)\" & $show"
run '<<< "$(...)" 4>log (substitution first)' 'data 0' "$(w 4) <<< \"\$(echo x)\" 4>log & $show"
run '4>log < <(...)' 'data 0' "$(w 4) 4>log < <(:) & $show"
run 'fd 3 open: 5>log < <(...)' 'data 0' "exec 3>x; $(w 5) 5>log < <(:) & $show"
run '4>log 5>"$(...)"' 'data 0' "$(w 4) 4>log 5>\"\$(echo /dev/null)\" & $show"
run '4>log 5< <(...) (procsub source)' 'data 0' "$(w 4) 4>log 5< <(:) & $show"
run '4>log heredoc with $(...)' 'data 0' "$(w 4) 4>log <<EOF &
\$(echo x)
EOF
$show"
if "$BASH_UNDER_TEST" -c ': "${ :; }"' 2>/dev/null; then
    run '4>log 5<"${ ...; }"' 'data 0' "$(w 4) 4>log 5<\"\${ echo /dev/null; }\" & $show"
else
    echo 'ok 4>log 5<"${ ...; }" # skip: no ${ ...; } in this bash'
fi
for n in 3 6 9 10 63 64 65; do
    run "$n>log <<< \"\$(...)\"" 'data 0' "$(w "$n") $n>log <<< \"\$(echo x)\" & $show"
done
run '4>log 5>&4- <<< "$(...)" (moved fd)' 'data 0' "$(w 5) 4>log 5>&4- <<< \"\$(echo x)\" & $show"

# Duplicating from a high fd the script never opened fails as in bash
# (EBADF, status 1, the program does not run), and no copy of the
# handshake reaches the program.
for n in 63 64 65 66; do
    run "5>&$n fails" '1 none' "exec 2>/dev/null; $(w 5) 5>&$n > log & wait \$!; r=\$?
echo \"\$r \$(< log)none\""
done

# A FIFO redirection after the fd-4 redirection; the script opens the
# writer only after the background start.
run '4>log < fifo' 'hi data 0' '
mkfifo f; "$SH" -c '"'"'read l; echo "$l data" >&4'"'"' 4>log < f & p=$!
exec 9> f; echo hi >&9; exec 9>&-; wait $p; r=$?; echo "$(< log) $r"'

# A redirection that closes fd 4 leaves it closed for the program.
run '4>&- <<< "$(...)" leaves fd 4 closed' 'closed 0' '
exec 4>x; "$SH" -c '"'"'[ -e /proc/$$/fd/4 ] && echo open || echo closed'"'"' 4>&- <<< "$(echo x)" > out &
wait $!; r=$?; echo "$(< out) $r"'

# The program gets exactly the fds the redirections give it: no copy of
# the handshake, and nothing closed.
# (fd 3 is sh's own directory stream for the glob.)
run 'program fds: 0 1 2 3 4 6' '0 1 2 3 4 6' '
"$SH" -c '"'"'cd /proc/$$/fd && echo *'"'"' 4>a 6>b <<< "$(echo x)" > out &
wait $!; echo $(< out)'

# The parent keeps the same fds after a background start. (Listed in the
# shell itself: a command substitution's child would race the parent
# closing that substitution's pipe.)
run 'parent fds unchanged' 'same' '
fds() { local n; REPLY=; for ((n = 0; n < 100; n++)); do [[ -e /proc/$$/fd/$n ]] && REPLY+=" $n"; done; }
fds; before=$REPLY
"$SLEEP" 0 4>log & wait $!
"$SH" -c : 4>log <<< "$(echo x)" & wait $!
fds; after=$REPLY
[[ $before == "$after" ]] && echo same || echo "$before / $after"'

# A redirection onto fd 4 no longer ends the handshake early: $! has
# exec'd before the shell goes on. Only for a shell with the handshake.
if [[ $(cd "$d" && timeout 20 "$BASH_UNDER_TEST" -c '"$SLEEP" 5 > /dev/null & p=$!
c=$(< /proc/$p/comm); kill "$p"; echo "$c"') != "${SLEEP##*/}" ]]; then
    echo "ok 4>log: \$! has exec'd before \$! is used # skip: no async exec handshake"
else
run '4>log: $! has exec'"'"'d before $! is used' 'ok' '
"$SLEEP" 5 4>log & p=$!
c=$(< /proc/$p/comm); kill "$p"; wait "$p" 2>/dev/null
[[ $c == "${SLEEP##*/}" ]] && echo ok || echo "comm=$c"'
fi

exit "$fail"
