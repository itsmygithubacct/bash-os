# Read by the interactive Bash of each target, in place of its bashrc:
#
#   env TWIN3_TOKEN=... bash --noprofile --rcfile target-init.bash -i
#
# It tells the explorer when the shell is at a prompt, takes commands from it
# and returns their output. See "The adapter" in README.md. Without a token,
# as in a nested shell, it does nothing.

if [[ ${TWIN3_TOKEN-} =~ ^[0-9a-f]{32}$ ]]; then

__t3_token=$TWIN3_TOKEN
unset TWIN3_TOKEN
BASH_ARGV0=bash           # both shells use the same name in their messages
HISTCONTROL=ignoreboth    # keeps the lines typed by the explorer out of history
__t3_stage='' __t3_id='' __t3_cmd='' __t3_run='' __t3_seq=0 __t3_last=0 __t3_cap=0

if { : >/dev/tty; } 2>/dev/null; then __t3_tty=/dev/tty; else __t3_tty=/proc/$$/fd/2; fi

# A record for the explorer. The terminal never shows it.
__t3_say() { builtin printf '\033]7733;%s;%s\007' "$__t3_token" "$1" >|"$__t3_tty"; }

# How to start a tool later, whatever happens to PATH or to its name.
__t3_find() {
    local -n __t3_ref=$1
    if [[ $(builtin type -t "$2") == builtin ]]; then __t3_ref=(builtin "$2")
    else __t3_ref=("$(builtin type -P "$2")"); fi
}
__t3_find __t3_sum cksum
__t3_find __t3_head head
__t3_find __t3_b64 base64

# Output is captured in files of this shell, in a folder of this user.
__t3_dir=${TWIN3_SCRATCH:-/tmp}/twin3-$UID
unset TWIN3_SCRATCH
[[ -d $__t3_dir ]] || mkdir -m 700 -- "$__t3_dir"
if [[ -d $__t3_dir && ! -L $__t3_dir && -O $__t3_dir ]]; then
    __t3_o=$__t3_dir/out.$$ __t3_e=$__t3_dir/err.$$
else
    builtin printf 'twin3: cannot use %s, so commands cannot be captured\n' "$__t3_dir" >&2
    __t3_o='' __t3_e=''
fi

# The functions switch off set -x and the like for themselves.

# __t3_add ID SEQ TEXT: one piece of a command.
__t3_add() {
    { local -; set +eux; } 2>/dev/null
    if [[ $2 == 0 ]]; then __t3_id=$1 __t3_seq=0 __t3_cmd=''; fi
    __t3_stage=add
    if [[ $1 == "$__t3_id" && $2 == "$__t3_seq" ]]; then
        __t3_cmd+=$3
        __t3_seq=$((__t3_seq + 1))
        __t3_say "got;$1;$2"
    fi
}

# __t3_go ID PIECES LIMIT: everything is here, so the command may run once.
# LIMIT is the number of bytes to return of each stream, or "live".
__t3_go() {
    { local -; set +eux; } 2>/dev/null
    if [[ $1 == "$__t3_id" && $2 == "$__t3_seq" ]]; then
        __t3_run=$__t3_cmd __t3_cap=$3 __t3_stage=run
        builtin history -s -- "$__t3_run"
        __t3_say "begin;$1"
    else
        __t3_run=: __t3_stage=''
        __t3_say "refused;$1"
    fi
    __t3_seq=-1
}

# The status of the command before, which the next one sees as $?.
__t3_was() { return "$__t3_last"; }

__t3_stream() {     # NAME FILE
    builtin printf '\033]7733;%s;%s;%s;' "$__t3_token" "$1" "$__t3_id"
    "${__t3_head[@]}" -c "$__t3_cap" <"$2" | "${__t3_b64[@]}" -w0
    builtin printf '\007'
}

__t3_report() {     # STATUS
    if [[ $__t3_cap == live ]]; then
        __t3_say "res;$__t3_id;$1;;"
    else
        __t3_say "res;$__t3_id;$1;$("${__t3_sum[@]}" <"$__t3_o");$("${__t3_sum[@]}" <"$__t3_e")"
        { __t3_stream out "$__t3_o"; __t3_stream err "$__t3_e"; } >|"$__t3_tty"
        : >|"$__t3_o"
        : >|"$__t3_e"
    fi
    __t3_say "end;$__t3_id"
}

# Messages show a line number, which would tell how long each shell has been
# open. Bash lets a prompt set it, so this ends PS1 and prints nothing.
__t3_line='${__t3_none[LINENO=0]+}'

# Runs before each prompt. A command that was interrupted, or stopped by an
# expansion error, also ends here.
__t3_prompt() {
    local __t3_rc=$? IFS=$' \t\n' -
    { set +eux; } 2>/dev/null
    case $__t3_stage in
        add) ;;
        run) __t3_stage='' __t3_last=$__t3_rc; __t3_report "$__t3_rc" ;;
        *) __t3_last=$__t3_rc ;;
    esac
    [[ ${PS1-} == *"$__t3_line" ]] || PS1=${PS1-}$__t3_line
    __t3_say "prompt;$__t3_rc"
}

PROMPT_COMMAND=__t3_prompt
if [[ ${TWIN3_TREE-} =~ ^[0-9a-f]{40}$ ]]; then
    __t3_say "hello;1;${BASH_VERSION//[^0-9A-Za-z. ()_-]/};$TWIN3_TREE"
else
    __t3_say "hello;1;${BASH_VERSION//[^0-9A-Za-z. ()_-]/}"
fi
unset TWIN3_TREE

fi
