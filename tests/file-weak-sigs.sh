#!/usr/bin/env bash
# tests/file-weak-sigs.sh [BINARY]
# r85-a2-003: text whose first two bytes are "MZ", "BM" or a valid zlib
# header is text, as file 5.46 says: those weak signatures are only tried on
# input that does not read as text. Binary input keeps the labels.
# The installed magic database is hidden, so the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-weak-sigs: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-weak-sigs: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-weak-sigs: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-weak-sigs.XXXXXX")
trap 'rm -rf "$work"' EXIT

printf 'x = 1\nprint(x)\n' > "$work/prog.py"
printf 'x y\n' > "$work/xy.txt"
printf '(r is a word\n' > "$work/paren.txt"
printf 'BMW parts list\n' > "$work/bm.txt"
printf 'MZ-80 notes\n' > "$work/mz.txt"
printf 'MZ\220\000\003\000\000\000\004\000' > "$work/mz.bin"
printf 'x\234\313H\315\311\311\007\000\006,\002\025' > "$work/z.bin"
printf 'BM\066\000\000\000\000\000\000\000\066\000\000\000\050\000\000\000' > "$work/bm.bin"

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for f in "$@"; do printf "%s\t%s\t%s\n" "$f" "$(file -b "$f")" "$(file -b --mime-type "$f")"; done'
names=(prog.py xy.txt paren.txt bm.txt mz.txt mz.bin z.bin bm.bin)
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$inner" sh "${names[@]}" \
    >"$work/out" 2>"$work/err"; then
  no "file runs on the fixtures: $(head -c 300 "$work/err")"
fi

declare -A want=(
  [prog.py]='ASCII text' [xy.txt]='ASCII text' [paren.txt]='ASCII text'
  [bm.txt]='ASCII text' [mz.txt]='ASCII text'
  [mz.bin]='MS-DOS executable' [z.bin]='zlib compressed data'
  [bm.bin]='PC bitmap, Windows 3.x format, cbSize 54, bits offset 54'
)
for n in "${names[@]}"; do
  line=$(grep -m1 "^$n"$'\t' "$work/out" || true)
  IFS=$'\t' read -r _ d m <<<"$line"
  if [[ $d == "${want[$n]}" ]]; then ok "$n: $d ($m)"; else no "$n: got '$d' want '${want[$n]}'"; fi
done

echo "file-weak-sigs: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
