# Shared helpers for the Debian system-script parity cases.
# The case is already running under the image shell. Re-invoke collected
# scripts with that same shell so the shebang does not switch interpreters.
run_script() {
    name=$1
    script=$2
    shift 2
    printf 'CASE %s\n' "$name"
    set +e
    "$BASH" "$script" "$@" >/tmp/out 2>/tmp/err
    rc=$?
    case $- in *e*) ;; *) set +e ;; esac
    printf 'status %s\n' "$rc"
    printf '%s\n' '--- stdout'
    cat /tmp/out
    printf '%s\n' '--- stderr'
    filter_stderr < /tmp/err
    printf '%s\n' "--- end $name"
}

# Cases may replace this to drop fields that cannot match across runs.
filter_stderr() {
    cat
}

list_tree() {
    dir=$1
    printf 'TREE %s\n' "$dir"
    [ -d "$dir" ] || return 0
    printf '%s\n' "$dir"/* | sort | while read -r f; do
        [ -f "$f" ] || continue
        contents=$(cat "$f")
        printf 'FILE %s %s\n%s\n' "${f##*/}" "${#contents}" "$contents"
    done
}
