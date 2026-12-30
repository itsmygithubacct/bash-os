#!/bin/bash
# Exercise the receiver with isolated home directories and a known executable.
set -euo pipefail
interpreter=${1:-/bin/bash}
payload=${2:-/bin/true}
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
export HOME="$root/home with spaces"
mkdir "$HOME"
up() { "$interpreter" --noprofile --norc scripts/bash-os-update "$@"; }
fail() { echo "update test failed: $*" >&2; exit 1; }
reject() {
    if up "$@" > "$root/rejected" 2>&1; then fail "accepted $*"; fi
    [[ -s $root/rejected ]] || fail 'missing diagnostic'
}
printf -v a '%040d' 1
printf -v b '%040d' 2
printf -v c '%040d' 3
machine=$(uname -m)
hash=$(sha256sum < "$payload")
hash=${hash%% *}
base=$HOME/.local/share/bash-os
bin=$HOME/.local/bin/bash-os
check() {
    local ver=$1 snapshot=$2
    [[ $(up --status | head -n 1) == "current $ver $a $snapshot $machine $hash" ]] || fail 'wrong current build'
    cmp "$payload" "$bin"
    [[ -x $bin ]] || fail 'missing executable bit'
}
[[ $(up --status) == 'current none' ]] || fail 'fresh status'
reject --dev
reject --rollback
reject --expect foo
reject --stage wrong 1.2.3 "$a" "$b" "$machine" "$hash" </dev/null
reject --stage stable 1.2.3 "$a" "$b" wrong "$hash" </dev/null
reject --stage stable ../bad "$a" "$b" "$machine" "$hash" </dev/null
reject --stage stable 1.2.3 "$a" "$b" "$machine" "$hash" </dev/null
echo short > "$root/partial"
reject --stage stable 1.2.3 "$a" "$b" "$machine" "$hash" < "$root/partial"
text_hash=$(sha256sum < "$root/partial")
reject --stage stable 1.2.3 "$a" "$b" "$machine" "${text_hash%% *}" < "$root/partial"
[[ ! -e $base/current && ! -L $bin ]] || fail 'activated rejected build'
up --stage stable 1.2.3 "$a" "$b" "$machine" "$hash" < "$payload"
[[ ! -L $bin && ! -L $base/current ]] || fail 'stage activated the build'
mkdir -p "$HOME/.local/bin"
echo keep > "$bin"
reject
[[ $(cat "$bin") == keep ]] || fail 'overwrote another installation'
rm "$bin"
up
check 1.2.3 "$b"
up --stage dev 1.2.4 "$a" "$c" "$machine" "$hash" < "$payload"
reject --dev --expect "$a"
reject --stage dev 1.2.5 "$a" "$c" "$machine" "$hash" < "$root/partial"
check 1.2.3 "$b"
up --dev --expect "$c"
up --dev
check 1.2.4 "$c"
up --rollback
check 1.2.3 "$b"
up --rollback
check 1.2.4 "$c"
up --stage local 1.2.4 "$a" "$a" "$machine" "$hash" < "$payload"
up --local --expect "$a"
check 1.2.4 "$a"
up
check 1.2.3 "$b"
reject --stage stable 1.2 "$a" "$b" "$machine" "$hash" < "$payload"
reject --stage stable 1.2.3.4.5 "$a" "$b" "$machine" "$hash" < "$payload"
up --stage stable 1.2.3.1 "$a" "$c" "$machine" "$hash" < "$payload"
up
check 1.2.3.1 "$c"
up --rollback
check 1.2.3 "$b"
(
    flock -n 8
    reject --dev
) 8>> "$base/.lock"
chmod u+w "$base/dev"
echo corrupt > "$base/dev"
reject --dev
check 1.2.3 "$b"
echo 'bash-os-update: staging, activation, rollback and refusal cases passed'
