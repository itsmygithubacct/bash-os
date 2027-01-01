#!/usr/bin/env bash
# Check printf's literal precision at the signed int limit.
set -eu
export LC_ALL=C
binary=$(readlink -f "$1")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

check() {
    local want=$1 output=$2 status=0
    shift 2
    "$binary" --noprofile --norc -c "$@" >"$tmp/out" 2>"$tmp/err" || status=$?
    if [[ $status != "$want" ]] || ! printf %s "$output" | cmp -s - "$tmp/out" ||
       { [[ $want == 0 ]] && [[ -s $tmp/err ]]; } ||
       { [[ $want != 0 ]] && [[ ! -s $tmp/err ]]; }; then
        printf 'printf precision failed for %s (exit %d)\n' "$*" "$status" >&2
        return 1
    fi
}

check 0 'def' 'printf "%.2147483647s" def'
check 0 'de' 'printf "%.000000000002s" def'
check 0 'de' 'printf "%.*s" 2 def'
for digits in 2147483648 4294967297 0000004294967296 18446744073709551616; do
    check 1 'a' 'printf "$1" def' bash "a%4.$digits"sb
    check 1 '' 'printf "$1" def' bash "%.$digits"c
    check 1 'a' 'printf -v result "$1" def; status=$?; printf "%s" "$result"; exit "$status"' bash "a%.$digits"sb
done
echo 'printf literal precision passed'
