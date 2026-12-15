#!/usr/bin/env bash
# A missing pattern and a failed loop redirect inside a case statement.
set -eu
bin=$(realpath "${1:-out/bash}")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
ln -s "$bin" dash
for pattern in '' 'a|'; do
    rc=0
    ./dash -n -c "case x in $pattern) echo no;; esac" >out 2>err || rc=$?
    [[ $rc == 2 && ! -s out ]]
    grep -Fq 'word unexpected (expecting ")")' err
done
for loop in while until; do
    printf '%s\n' 'case x in' 'x)' "$loop read x; do" 'echo "$x"' 'done <missing || exit 3;;' 'esac' >nested.sh
    rc=0
    ./dash nested.sh >out 2>err || rc=$?
    [[ $rc == 3 && ! -s out ]]
    grep -Fxq 'nested.sh: 3: cannot open missing: No such file' err
done
