# Sourced from BASH_ENV. A function hides the candidate's git builtin
# so child scripts find the wrapper, and `builtin git` still works.
# Debian has no git builtin, so this does nothing there.
if [ "$(type -t git 2>/dev/null || true)" = builtin ]; then
    git() { /work/git-exec/git "$@"; }
fi
