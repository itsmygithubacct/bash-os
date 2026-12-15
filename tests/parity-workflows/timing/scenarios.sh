# shellcheck shell=bash
# Job scenarios, run by runner.py in the Bash under test.
# Arguments: SCENARIO FIXTURE_DIR LIMIT (seconds; a backstop, never an ordering).
#
# stdout is the event log: sequence, time, event, symbolic job, status.
# Only the main shell writes it. Avoid foreground children and command
# substitutions here: waiting for them could disturb the job table being tested.
set -u
scenario=$1 dir=$2 limit=$3
declare -A pid=() name=() gate=()
seq=0

emit() {
    printf '%d\t%s\t%s\t%s\t%s\n' "$((++seq))" "${EPOCHREALTIME-}" "$1" "$2" "$3"
}

die() { printf 'timing: %s\n' "$1" >&2; exit 97; }

# Block until one line arrives on descriptor $1.
hold() { local token; read -r -t "$limit" token <&"$1" || die 'gate expired'; }

# Opening a FIFO read-write never blocks, and the release stays buffered.
open_gate() { local fd; exec {fd}<>"$dir/$1"; gate[$1]=$fd; }

release() { emit release "$1" -; printf 'go\n' >&"${gate[$1]}"; }

# spawn JOB STATUS: a child which exits with STATUS once released.
spawn() {
    open_gate "$1"
    ( hold "${gate[$1]}"; exit "$2" ) &
    pid[$1]=$!
    name[$!]=$1
    emit start "$1" -
}

# A zombie still answers kill -0, so failure means Bash itself reaped the child.
await_reaped() {
    local stop=$((SECONDS + limit))
    while kill -0 "${pid[$1]}" 2>/dev/null; do
        ((SECONDS < stop)) || die "$1 was not reaped"
    done
    emit reaped "$1" -
}

check_running() {
    if kill -0 "${pid[$1]}" 2>/dev/null; then emit running "$1" -
    else emit gone "$1" -; fi
}

# wait_next [PID...]: record which symbolic job wait -n -p selected.
wait_next() {
    local rc who
    finished=stale
    wait -n -p finished "$@"
    rc=$?
    if [[ -z ${finished:+set} ]]; then who=none
    else who=${name[$finished]-unknown}; fi
    emit wait-n "$who" "$rc"
}

wait_n_p() {
    spawn alpha 11
    spawn beta 12
    release beta
    wait_next "${pid[alpha]}" "${pid[beta]}"
    check_running alpha
    release alpha
    wait_next
    wait_next       # nothing left: 127, and the variable is unset
}

# The gated equivalent of tests/wait-completed-jobs.sh.
coproc_then_job() {
    local line in out
    coproc C { hold 0; printf 'done\n'; exit 7; }
    # Bash discards C and C_PID when it reaps the coprocess. Copy them while
    # the coprocess is still held at its gate.
    pid[coproc]=$C_PID
    name[$C_PID]=coproc
    exec {in}<&"${C[0]}" {out}>&"${C[1]}"
    emit start coproc -
    emit release coproc -
    printf 'go\n' >&"$out"
    read -r -t "$limit" line <&"$in" || die 'no coprocess output'
    [[ $line == done ]] || die 'wrong coprocess output'
    emit output coproc -
    [[ $1 == racing ]] || await_reaped coproc
    wait
    emit wait-all - "$?"
    exec {in}<&- {out}>&-
    spawn next 4
    release next
    wait_next
}

ordered_exits() {
    local job
    spawn alpha 21
    spawn beta 22
    spawn gamma 23
    for job in gamma alpha beta; do
        release "$job"
        wait_next
    done
}

retained_status() {
    local job
    spawn alpha 41
    spawn beta 42
    spawn gamma 43
    for job in gamma alpha beta; do
        release "$job"
        await_reaped "$job"
    done
    for job in alpha beta gamma; do
        wait "${pid[$job]}"
        emit wait-pid "$job" "$?"
    done
}

# pipeline JOB PRODUCER_STATUS CONSUMER_STATUS
pipeline() {
    open_gate "$1-producer"
    open_gate "$1-consumer"
    open_gate "$1-ack"
    {
        hold "${gate[$1-producer]}"
        printf 'one\ntwo\n'
        exit "$2"
    } | {
        mapfile -t lines
        [[ ${lines[*]} == 'one two' ]] || die 'wrong pipe data'
        printf 'eof\n' >&"${gate[$1-ack]}"
        hold "${gate[$1-consumer]}"
        exit "$3"
    } &
    pid[$1]=$!
    name[$!]=$1
    emit start "$1" -
    release "$1-producer"
    hold "${gate[$1-ack]}"
    emit pipe-eof "$1" -
    check_running "$1"
    release "$1-consumer"
    wait_next
}

emit shell - "${BASH_VERSION-unknown}"
case $scenario in
    wait-n-p) wait_n_p ;;
    coproc-finished) coproc_then_job finished ;;
    coproc-racing) coproc_then_job racing ;;
    ordered-exits) ordered_exits ;;
    retained-status) retained_status ;;
    pipe-completion)
        pipeline plain 31 32
        set -o pipefail
        pipeline pipefail 33 0
        ;;
    *) die "unknown scenario: $scenario" ;;
esac
emit end - -
exit 0
