#!/usr/bin/env bash
# A bare wait must consume a coprocess whether it is running or already done.
set -eu
shell=$(realpath "${1:-out/bash}")
for pause in 0 0.1; do
    "$shell" -c '
        # Keep the pipe open until the parent has read the marker. Otherwise
        # an early exit can close the descriptor before the read starts.
        coproc C { printf "done\n"; read -r release || exit 1; exit 7; }
        read -r line <&"${C[0]}" || exit 1
        [[ $line == done ]] || exit 1
        printf "go\n" >&"${C[1]}" || exit 1
        sleep "$1"
        wait || exit 1
        (sleep 0.05; exit 4) &
        next=$!
        wait -n -p finished
        rc=$?
        [[ $rc == 4 && $finished == "$next" ]] || {
            echo "expected $next status 4, got $finished status $rc" >&2
            exit 1
        }
    ' bash "$pause"
done
