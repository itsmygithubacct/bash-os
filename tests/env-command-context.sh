#!/usr/bin/env bash
# Compare the exported command path and shell level using only fixture data.
set -eu
shell=$(realpath "${1:-out/bash}")
check() {
    local command=$1 want got
    want=$(/usr/bin/env -i PATH=/usr/bin:/bin SHLVL=1 /bin/bash --noprofile --norc -c "$command")
    got=$(/usr/bin/env -i PATH=/usr/bin:/bin SHLVL=1 "$shell" --noprofile --norc -c "$command") || got="rc=$? $got"
    if [[ $want != "$got" ]]; then
        printf 'FAIL %s, expected %q, got %q\n' "$command" "$want" "$got"
        fail=1
    fi
}
fail=0
check 'printenv SHLVL _'
check '(printenv SHLVL _)'
check 'printenv SHLVL _; echo "$SHLVL"'
check 'printenv SHLVL _ | cat'
check 'exec printenv SHLVL'
check 'echo "$(printenv SHLVL _)"'
check 'V=example printenv V SHLVL _'
check 'env'
check 'env -u _'
check 'env -i V=example'
check 'env _=explicit SHLVL=23'
check 'env printenv SHLVL _'
exit "$fail"
