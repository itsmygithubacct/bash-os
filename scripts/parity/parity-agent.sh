#!/usr/bin/env bash
# parity-agent.sh: open a coding agent in a pane on the left half of the twin
# tmux session (bash-os-parity-test) and set it finding, fixing and
# confirming parity differences. See test-parity.md.
set -euo pipefail

session=bash-os-parity-test
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../.." && pwd)
state="$HOME/.local/projects/bash-os"
config="$state/config"

usage() {
    cat <<EOF
Usage: $0 [--loop [N]] [--prompt FILE] [--replace] HARNESS [EXTRA PROMPT...]

Opens HARNESS (claude, codex, grok or pi) in a pane taking the left half of
the $session tmux session, starting the twin if needed, with the prompt in
scripts/parity/agent-prompt.md (or FILE) plus any EXTRA words.

  --loop [N]   run the harness non-interactively, one find-fix-rebuild cycle
               per run, N times (default: until $state/agent.stop exists)
  --prompt F   use F instead of agent-prompt.md
  --replace    close an agent pane that is already open first

Set PARITY_AGENT_CMD to run another program; the prompt is its last argument.
EOF
}

loop=0 count=0 prompt_file="$here/agent-prompt.md" replace=0
while (( $# )); do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --loop) loop=1; if [[ ${2:-} =~ ^[0-9]+$ ]]; then count=$2; shift; fi ;;
        --prompt) prompt_file=${2:?--prompt needs a file}; shift ;;
        --replace) replace=1 ;;
        --run-pane) break ;;
        -*) usage >&2; exit 2 ;;
        *) break ;;
    esac
    shift
done

# The command for HARNESS: interactive, or one non-interactive run with --loop.
harness_cmd() {
    local h=$1 once=$2
    if [[ -n ${PARITY_AGENT_CMD:-} ]]; then echo "$PARITY_AGENT_CMD"; return; fi
    case $h:$once in
        claude:0) echo "claude --dangerously-skip-permissions" ;;
        claude:1) echo "claude -p --dangerously-skip-permissions" ;;
        codex:0) echo "codex --yolo" ;;
        codex:1) echo "codex exec --dangerously-bypass-approvals-and-sandbox" ;;
        grok:0) echo "grok --always-approve" ;;
        grok:1) echo "grok --always-approve -p" ;;
        pi:0) echo "pi" ;;
        pi:1) echo "pi -p" ;;
        *) return 1 ;;
    esac
}

# --run-pane: what the pane itself executes.
if [[ ${1:-} == --run-pane ]]; then
    shift
    # the launcher resolves the command: the pane does not inherit its environment
    h=$1 once=$2 count=$3 prompt=$4 command=$5
    cd "$repo"
    [[ -r $config ]] && source "$config"
    export TWIN_HOST GATE TWIN_LOGS
    read -ra cmd <<<"$command"
    if (( once == 0 )); then
        "${cmd[@]}" "$(cat "$prompt")" || true
    else
        rm -f "$state/agent.stop"
        n=0
        while [[ ! -e $state/agent.stop ]] && (( count == 0 || n < count )); do
            n=$((n + 1))
            printf '\n=== %s: cycle %d, %s ===\n' "$h" "$n" "$(date '+%F %T')"
            "${cmd[@]}" "$(cat "$prompt")

This is one unattended run: do one full cycle (find one real difference,
record it, fix it, commit and push, rebuild, confirm), report what you did,
and end. The next run starts fresh, so leave the tracking files current." || true
            sleep 5
        done
        echo "agent loop ended after $n cycle(s)"
    fi
    read -rp 'agent finished; press Enter to close this pane'
    exit 0
fi

harness=${1:-}
[[ -n $harness ]] || { usage >&2; exit 2; }
shift
cmd=$(harness_cmd "$harness" "$loop") || { echo "parity-agent: unknown harness $harness (claude, codex, grok or pi)" >&2; exit 2; }
command -v "${cmd%% *}" >/dev/null || { echo "parity-agent: ${cmd%% *} is not installed or not on PATH" >&2; exit 1; }
[[ -r $prompt_file ]] || { echo "parity-agent: cannot read $prompt_file" >&2; exit 1; }
command -v tmux >/dev/null || { echo "parity-agent: tmux is needed" >&2; exit 1; }

# The prompt, with the checkout filled in and any extra words, kept privately.
mkdir -p -m 700 "$state"
prompt="$state/agent-prompt-$harness.md"
{ sed "s|@REPO@|$repo|g" "$prompt_file"; (( $# )) && printf '\n%s\n' "$*"; } > "$prompt"
chmod 600 "$prompt"

agent_panes() {
    tmux list-panes -t "=$session:0" -F '#{pane_id} #{@parity-agent}' 2>/dev/null | awk '$2 != "" { print $1 }'
}
existing=$(agent_panes || true)
if [[ -n $existing ]]; then
    (( replace )) || { echo "parity-agent: an agent pane is already open in $session (use --replace)" >&2; exit 1; }
    for p in $existing; do tmux kill-pane -t "$p"; done
fi

run=(bash "$here/parity-agent.sh" --run-pane "$harness" "$loop" "$count" "$prompt" "$cmd")
printf -v pane_cmd '%q ' "${run[@]}"
if tmux has-session -t "=$session" 2>/dev/null; then
    # full height, on the left, half the width
    pane=$(tmux split-window -fhb -l 50% -t "=$session:0" -c "$repo" -P -F '#{pane_id}' "$pane_cmd")
    fresh=0
else
    tmux new-session -d -s "$session" -x 220 -y 55 -c "$repo" "$pane_cmd"
    pane=$(tmux list-panes -t "=$session:0" -F '#{pane_id}' | head -1)
    fresh=1
fi
tmux set-option -p -t "$pane" @parity-agent "$harness"
tmux set-option -p -t "$pane" allow-set-title off 2>/dev/null || true
tmux select-pane -t "$pane" -T "agent: $harness"
tmux set-option -t "$session" pane-border-status top
tmux set-option -t "$session" mouse on

# Start the twin beside it when it is not running; it takes the right half.
"$here/test-parity.sh" </dev/null
tmux select-pane -t "$pane"
if (( fresh )) && command -v kilix >/dev/null && [[ -z $(tmux list-clients -t "=$session" 2>/dev/null) ]]; then
    kilix @ launch --type=tab "--tab-title=parity agent" tmux attach -t "$session" >/dev/null 2>&1 || true
fi
echo "$harness is running in the left pane of $session: tmux attach -t $session"
(( loop )) && echo "stop the loop after its current cycle: touch $state/agent.stop"
exit 0
