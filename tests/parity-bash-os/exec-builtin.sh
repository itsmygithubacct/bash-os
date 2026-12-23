#!/bin/bash-os
# Path entry for a shell builtin. exec and which only see files; the
# builtin still runs in this process, under the name of the command.
name=${0##*/}
# A program passes on the environment it was given. Bash adds SHLVL and PWD
# to it, so take them back to what this process started with.
unset had_level had_pwd
while IFS= read -r -d '' entry; do
    case $entry in
        SHLVL=*) had_level=${entry#SHLVL=} ;;
        PWD=*) had_pwd=${entry#PWD=} ;;
    esac
done < /proc/self/environ
if [[ ${had_level+set} ]]; then SHLVL=$had_level; else unset SHLVL; fi
if [[ ${had_pwd+set} ]]; then PWD=$had_pwd; else export -n PWD; fi
BASHOS_SHIM_COMMAND="$name=$name"
case $name in
    # The programs differ from the shell's builtins of these names: printf has
    # no -v, pwd shows the physical directory, and most take --help.
    printf | pwd | echo | true | false | test | '[' | kill) coreutils "$name" "$@" ;;
    *) builtin "$name" "$@" ;;
esac
