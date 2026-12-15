#!/bin/bash
# An absent interpreter is distinct from one that exists but cannot run.
set -eu
shell=$(realpath "${1:-out/bash}")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
printf '#!/no/such/interpreter\necho wrong\n' >missing
printf '#!/bin/bash\r\necho wrong\r\n' >crlf
printf '#!%s/disabled\necho wrong\n' "$d" >denied
: > disabled
chmod 644 disabled
chmod 755 missing crlf denied
for name in bash sh; do
    ln -s "$shell" "$name"
    for command in missing crlf denied; do
        want=127
        if [[ $command == denied ]]; then want=126; fi
        status=0
        "./$name" -c './"$1"; exit $?' test "$command" >out 2>err || status=$?
        if [[ $status != "$want" || -s out || ! -s err ]]; then
            echo "$name $command returned $status, expected $want" >&2
            exit 1
        fi
    done
done
