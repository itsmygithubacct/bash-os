#!/usr/bin/env bash
# tests/file-git-index.sh [BINARY]
# r96-a2-004: a Git index is "Git index, version N, M entries" and a Git
# packfile "Git pack, version N, M objects", as file 5.46 names them, not
# "data" and a bare "Git pack". The installed magic database is hidden, so
# the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-git-index: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-git-index: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-git-index: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-git-index.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=()
fx(){ printf "$2" > "$work/$1"; names+=("$1"); want+=("$3"); }
# Headers laid out as Git writes them: magic, big-endian version, count.
fx index-v2 'DIRC\0\0\0\2\0\0\0\1\0\0\0\0' 'Git index, version 2, 1 entries'
fx index-v4 'DIRC\0\0\0\4\0\0\0\3\0\0\0\0' 'Git index, version 4, 3 entries'
fx index-empty 'DIRC\0\0\0\2\0\0\0\0\0\0\0\0' 'Git index, version 2'
fx index-short 'DIRC' 'Git index'
fx pack-v2 'PACK\0\0\0\2\0\0\0\3xxxxxxxxxxxx' 'Git pack, version 2, 3 objects'
fx pack-v9 'PACK\0\0\0\11\0\0\0\3xxxxxxxxxxxx' 'data'
if command -v git >/dev/null; then
  git init -q "$work/repo" && printf 'a\n' > "$work/repo/a" && git -C "$work/repo" add a \
    && cp "$work/repo/.git/index" "$work/real-index" && names+=(real-index) && want+=('Git index, version 2, 1 entries')
fi

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for f in "$@"; do printf "%s\t%s\n" "$f" "$(file -b "$f")"; done'
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$inner" sh "${names[@]}" \
    >"$work/out" 2>"$work/err"; then
  no "file runs on the fixtures: $(head -c 300 "$work/err")"
fi

for i in "${!names[@]}"; do
  n=${names[i]}
  line=$(grep -m1 "^$n"$'\t' "$work/out" || true)
  IFS=$'\t' read -r _ d <<<"$line"
  if [[ $d == "${want[i]}" ]]; then ok "$n: $d"; else no "$n: got '$d' want '${want[i]}'"; fi
done

echo "file-git-index: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
