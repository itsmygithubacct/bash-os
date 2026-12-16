#!/bin/bash
# SPDX-License-Identifier: MIT
# Run one of the run-parity.sh scripts where it can be watched live.
#
#   watch-in-tmux.sh SESSION WORKSPACE SCRIPT [ARG...]
#
# The tmux session has the progress on top, Debian's output of the current case
# at the lower left and bash-os's at the lower right. From a terminal this
# attaches to it; otherwise it prints the command that does. Either way it
# returns SCRIPT's exit status, and detaching does not stop the run. The session
# stays open for reading until Enter is pressed there or the next run starts.
set -u
here=$(cd "$(dirname "$0")" && pwd)

follow() {  # follow WORKSPACE SIDE: show each result's output as it is written
    local ws=$1 side=$2 dir last='' reader=''
    trap '[[ -z $reader ]] || kill "$reader" 2>/dev/null' EXIT
    while :; do
        dir=$(find "$ws/results" -mindepth 1 -maxdepth 1 -type d -newer "$ws/.watch/started" \
              -printf '%T@ %p\n' 2>/dev/null | sort -n | tail -n 1 | cut -d' ' -f2-)
        if [[ -n $dir && $dir != "$last" && -e $dir/$side/stdout ]]; then
            if [[ -n $reader ]]; then sleep 0.3; kill "$reader" 2>/dev/null; wait "$reader" 2>/dev/null; fi
            last=$dir
            printf '\n\033[1m== %s ==\033[0m\n' "$(cat "$ws/.watch/case" 2>/dev/null)"
            tail -q -n +1 -f "$dir/$side/stdout" "$dir/$side/stderr" 2>/dev/null & reader=$!
        fi
        sleep 0.2
    done
}

run() {  # run WORKSPACE SCRIPT [ARG...]: the progress pane
    local ws=$1 line rc; shift
    PARITY_TMUX=0 "$@" 2>&1 | while IFS= read -r line; do
        if [[ $line == '==== '*' ====' ]]; then
            line=${line#==== }; printf '%s\n' "${line% ====}" > "$ws/.watch/case"
            line="==== $line"
        fi
        case $line in
            'PASS '*) printf '\033[32m%s\033[0m\n' "$line" ;;
            'FAIL '*) printf '\033[1;31m%s\033[0m\n' "$line" ;;
            *) printf '%s\n' "$line" ;;
        esac
        printf '%s\n' "$line" >> "$ws/.watch/log"
    done
    rc=${PIPESTATUS[0]}
    printf '\n%s passed, %s failed, exit status %s. Enter closes this session.\n' \
        "$(grep -c '^PASS ' "$ws/.watch/log")" "$(grep -c '^FAIL ' "$ws/.watch/log")" "$rc"
    printf '%s\n' "$rc" > "$ws/.watch/status.new" && mv "$ws/.watch/status.new" "$ws/.watch/status"
    tmux set-option @parity-finished 1
    read -r
    tmux kill-session
}

case ${1-} in
    --follow) shift; follow "$@"; exit ;;
    --run) shift; run "$@"; exit ;;
esac
(($# >= 3)) || { printf 'usage: %s SESSION WORKSPACE SCRIPT [ARG...]\n' "$0" >&2; exit 2; }
session=$1 ws=$2; shift 2
mkdir -p "$ws/.watch" "$ws/results"
if tmux has-session -t "=$session" 2>/dev/null; then
    if [[ $(tmux show-options -qv -t "=$session:" @parity-finished) != 1 ]]; then
        printf 'A run is in progress: tmux attach -t %s\n' "$session" >&2; exit 2
    fi
    tmux kill-session -t "=$session"
fi
rm -f "$ws/.watch/status" "$ws/.watch/case" "$ws/.watch/log"
: > "$ws/.watch/started"; : > "$ws/.watch/log"
# tmux's server keeps the environment it started with, so pass ours on.
keep=(-e "PATH=$PATH" -e "PARITY_WORKSPACE=$ws")
for name in PARITY_CANDIDATE BASH_OS_ARCHIVE_PATHS DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG; do
    [[ -z ${!name-} ]] || keep+=(-e "$name=${!name}")
done
me=$here/${0##*/}
top=$(tmux new-session -d -P -F '#{pane_id}' -s "$session" -x 200 -y 50 "${keep[@]}" \
      bash "$me" --run "$ws" "$@") || exit 2
left=$(tmux split-window -d -v -l 65% -P -F '#{pane_id}' -t "$top" bash "$me" --follow "$ws" reference)
right=$(tmux split-window -d -h -l 50% -P -F '#{pane_id}' -t "$left" bash "$me" --follow "$ws" candidate)
tmux set-option -t "$session" -w pane-border-status top
tmux set-option -t "$session" -w pane-border-format ' #{pane_title} '
tmux set-option -t "$session" mouse on
tmux select-pane -t "$left" -T Debian; tmux select-pane -t "$right" -T bash-os
tmux select-pane -t "$top" -T "$session"
if [[ -t 0 && -t 1 ]]; then
    if [[ -n ${TMUX-} ]]; then tmux switch-client -t "=$session"; else tmux attach-session -t "=$session"; fi
else
    printf 'Watch it live: tmux attach -t %s\n' "$session"
fi
while [[ ! -e $ws/.watch/status ]]; do
    tmux has-session -t "=$session" 2>/dev/null || { echo "The tmux session ended before the run did." >&2; exit 1; }
    sleep 0.5
done
cat "$ws/.watch/log"
exit "$(cat "$ws/.watch/status")"
