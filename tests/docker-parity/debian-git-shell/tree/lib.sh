# Shared helpers for the Debian git shell-tool cases.
# The case is already running under the image shell. Re-invoke the
# collected scripts with that same shell.
run_script() {
    name=$1
    script=$2
    shift 2
    printf 'CASE %s\n' "$name"
    set +e
    "$BASH" "$script" "$@" >/tmp/out 2>/tmp/err
    rc=$?
    set +e
    printf 'status %s\n' "$rc"
    printf '%s\n' '--- stdout'
    filter_stdout < /tmp/out
    printf '%s\n' '--- stderr'
    filter_stderr < /tmp/err
    printf '%s\n' "--- end $name"
}

filter_stdout() {
    cat
}

filter_stderr() {
    cat
}

git_env() {
    export GIT_EXEC_PATH=/work/git-exec
    export PATH="/work/git-exec:$PATH"
    # New shells, including the collected scripts, must find the wrapper.
    export BASH_ENV=/work/disable-git-builtin.sh
    export GIT_AUTHOR_NAME=Parity
    export GIT_AUTHOR_EMAIL=parity@example.com
    export GIT_AUTHOR_DATE='2020-01-02T03:04:05Z'
    export GIT_COMMITTER_NAME=Parity
    export GIT_COMMITTER_EMAIL=parity@example.com
    export GIT_COMMITTER_DATE='2020-01-02T03:04:05Z'
    export GIT_CONFIG_NOSYSTEM=1
    export GIT_CONFIG_GLOBAL=/dev/null
    export GIT_CONFIG_SYSTEM=/dev/null
    export GIT_TERMINAL_PROMPT=0
    export GIT_PAGER=cat
    export PAGER=cat
    export FILTER_BRANCH_SQUELCH_WARNING=1
    export GIT_INTERNAL_GETTEXT_TEST_FALLBACKS=1
    unset DISPLAY VISUAL EDITOR GNOME_DESKTOP_SESSION_ID
}

new_repo() {
    dir=$1
    rm -rf "$dir"
    git init -q -b master "$dir"
}

report_index() {
    printf 'TREE %s\n' "$(git write-tree 2>/dev/null || printf missing)"
    git ls-files
}
