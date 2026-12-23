#!/usr/bin/env bash
set -euo pipefail

session=bash-os-parity-test
config="$HOME/.local/projects/bash-os/config"
rules="${config%/*}/commit-rules.md"
if [[ ! -e $rules ]]; then
    (umask 077; mkdir -p -- "${config%/*}"; : >> "$rules")
fi
if [[ -r $config ]]; then
    source "$config"
fi
launcher="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/twin"
host=${TWIN_HOST:?Set TWIN_HOST in $config}
: "${GATE:?Set GATE in $config}" "${TWIN_LOGS:?Set TWIN_LOGS in $config}"
export TWIN_HOST GATE TWIN_LOGS
# The input pane, found by its title: an agent pane (parity-agent.sh) may
# sit to its left, so its number is not fixed.
input_pane() {
    tmux list-panes -t "=$session:0" -F '#{pane_id} #{pane_title}' 2>/dev/null |
        awk '$2 == "input:" { print $1; exit }'
}

# Serialize startup and input without passing the lock to tmux or SSH.
exec 9>"${XDG_RUNTIME_DIR:-$HOME}/.$session.lock"
flock 9

fail() {
    echo "test-parity: $*" >&2
    exit 1
}

start_twin() {
    [[ -x $launcher ]] || fail "Cannot execute $launcher."
    "$launcher" 9>&- || tmux has-session -t "=$session" 2>/dev/null || fail "Twin startup failed"
}

restarted=0
if [[ ${1:-} == --rebuild-bash-os ]]; then
    "$launcher" rebuild "${2:?Missing checkout}" 9>&-
    restarted=1  # Never silently fall back to the default checkout.
    shift 2
elif ! tmux has-session -t "=$session" 2>/dev/null || [[ -z $(input_pane) ]]; then
    start_twin
fi

deadline=$((SECONDS + ${TWIN_READY_TIMEOUT:-3600}))
stray_reply='(^|'$'\n'')twin [0-9]+> :>\|[[:alnum:]_.-]+\([0-9.]+\)[^'$'\n'']*'$'\n''*$'
while :; do
    target=$(input_pane)
    [[ -n $target ]] || fail "Cannot find the twin input pane in $session"
    title=$(tmux display-message -p -t "$target" '#{pane_title}')
    [[ $title =~ ^input:\ twin\ ([0-9]{4}-[0-9]{6}), ]] ||
        fail "Cannot identify twin input pane in $session"
    id=${BASH_REMATCH[1]}
    if [[ ${checked_id:-} != "$id" ]]; then
        metadata="$TWIN_LOGS/$id/session.json"
        recorded_host=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["host"])' "$metadata")
        [[ $recorded_host == "$host" ]] || fail "Session uses $recorded_host. Set TWIN_HOST accordingly."
        checked_id=$id
    fi
    screen=$(tmux capture-pane -pt "$target")
    if [[ $screen =~ (^|$'\n')twin\ [0-9]+\>\ *$ ]]; then
        # An idle prompt can survive a stopped container. A connection error
        # must leave the session intact.
        running=$(ssh -o BatchMode=yes -o ConnectTimeout=10 -o ControlMaster=auto \
            -o 'ControlPath=~/.ssh/twin-%r@%h:%p' -o ControlPersist=30m "$host" \
            "docker ps --format '{{.Names}}'" 9>&-) || fail "Cannot check Docker on $host"
        if grep -Fxq "twin-$id-debian" <<<"$running" &&
           grep -Fxq "twin-$id-bash-os" <<<"$running"; then
            break
        fi
    elif [[ $screen =~ $stray_reply ]]; then
        # A terminal that attached answered a question about its name, and the
        # answer opened readline's search. ^G ends the search and leaves what
        # somebody typed.
        (( SECONDS < deadline )) || fail "Timed out waiting for twin $id. Check $session"
        tmux send-keys -t "$target" C-g
        sleep 1
        continue
    elif [[ $screen != *'press Enter to close'* ]]; then
        (( SECONDS < deadline )) || fail "Timed out waiting for twin $id. Check $session"
        sleep 1
        continue
    fi

    (( restarted == 0 )) || fail "Twin $id failed to start. Check $session"
    echo "Restarting stopped twin $id on $host" >&2
    "$launcher" stop "$id" 9>&-
    start_twin
    restarted=1
done

if [[ -n ${1:-} ]]; then
    tmux send-keys -t "$target" -l -- "$*"
    tmux send-keys -t "$target" Enter
fi
