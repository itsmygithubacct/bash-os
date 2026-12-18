#!/bin/bash-os
# Path entry for a Debian command that is another bash-os builtin with
# options: arch is uname -m, dir is ls -C -b and vdir is ls -l -b.
case ${0##*/} in
    arch) uname -m "$@" ;;
    dir) ls -C -b "$@" ;;
    vdir) ls -l -b "$@" ;;
    *) echo "command-alias: unknown name ${0##*/}" >&2; exit 127 ;;
esac
