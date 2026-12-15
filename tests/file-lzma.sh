#!/usr/bin/env bash
# tests/file-lzma.sh [BINARY]
# r97-a5-002: an LZMA-alone stream (.lzma, xz --format=lzma) is "LZMA
# compressed data, streamed" or "..., non-streamed, size N", as file 5.46
# names it, with MIME type application/x-lzma and extension lzma, and -z/-Z
# look inside it. It used to be "data". The installed magic database is
# hidden, so the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-lzma: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-lzma: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-lzma: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-lzma.XXXXXX")
trap 'rm -rf "$work"' EXIT

hex(){ local h=$1 o=; while [[ $h ]]; do o+="\\x${h:0:2}"; h=${h:2}; done; printf "$o"; }
# printf 'hello\n' | xz --format=lzma: properties 0x5d, a 8 MiB dictionary,
# the size as all ones (streamed), then the range-coded data.
body=00341949ee8ddd3d3adfffffdd120000
hex "5d00008000ffffffffffffffff$body" > "$work/s.lzma"
# The same stream with its size (6) in the header.
hex "5d000080000600000000000000$body" > "$work/ns.lzma"
hex "5d00008000ffffffffffffffff01" > "$work/byte13"      # range coder byte not 0
hex "5d00018000ffffffffffffffff0000" > "$work/dict"     # dictionary low bytes not 0
hex "5d00008000ffffffffffffff" > "$work/short"           # header cut short

cases=() want=()
c(){ cases+=("$1"); want+=("$2"); }
c 's.lzma' 'LZMA compressed data, streamed'
c 'ns.lzma' 'LZMA compressed data, non-streamed, size 6'
c '--mime-type s.lzma' 'application/x-lzma'
c '-i ns.lzma' 'application/x-lzma; charset=binary'
c '--extension s.lzma' 'lzma'
c '-z s.lzma' 'ASCII text (LZMA compressed data, streamed)'
c '-z ns.lzma' 'ASCII text (LZMA compressed data, non-streamed, size 6)'
c '-Z s.lzma' 'ASCII text'
c '-z -i s.lzma' 'text/plain; charset=us-ascii compressed-encoding=application/x-lzma; charset=binary'
c 'byte13' 'data'
c 'dict' 'data'
c 'short' 'data'

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for c in "$@"; do read -ra a <<<"$c"; printf "%s\t%s\n" "$c" "$(file -b "${a[@]}")"; done'
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$inner" sh "${cases[@]}" \
    >"$work/out" 2>"$work/err"; then
  no "file runs on the fixtures: $(head -c 300 "$work/err")"
fi

for i in "${!cases[@]}"; do
  line=$(grep -m1 -F -- "${cases[i]}"$'\t' "$work/out" || true)
  got=${line#*$'\t'}
  if [[ $line && $got == "${want[i]}" ]]; then ok "${cases[i]}: $got"
  else no "${cases[i]}: got '$got' want '${want[i]}'"; fi
done

echo "file-lzma: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
