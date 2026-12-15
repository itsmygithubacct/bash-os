#!/usr/bin/env bash
# tests/file-pyc.sh [BINARY]
# r83-a2-001: Python byte-compiled modules (.pyc) are named as file 5.46
# names them, with MIME type application/x-bytecode.python. CPython 3.14
# modules (magic 3600 and up), which file 5.46 calls "data", are named
# "CPython 3.14 or newer", the label 5.46 keeps for them.
# The installed magic database is hidden, so the curated table answers both
# the description and the MIME type.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-pyc: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-pyc: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-pyc: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "$HERE/build/.file-pyc.XXXXXX")
trap 'rm -rf "$work"' EXIT

# magic (2 bytes LE) "\r\n", flags, then mtime and size or an 8-byte hash.
body='\343\000\000\000\000\000\000\000'
printf '\363\015\015\012\000\000\000\000\147\240\025\153\040\000\000\000'"$body" > "$work/c313.pyc"
printf '\363\015\015\012\003\000\000\000\000\001\002\003\004\005\006\007'"$body" > "$work/hash.pyc"
printf '\363\015\015\012\001\000\000\000\001\002\003\004' > "$work/hash12.pyc"
printf '\125\015\015\012\000\000\000\000\147\240\025\153\040\000\000\000'"$body" > "$work/c38.pyc"
printf '\247\015\015\012\000\000\000\000\000\000\000\000\377\377\377\377'"$body" > "$work/c311.pyc"
printf '\363\015\015\012\000\000\000\000\147\240\025\153' > "$work/short12.pyc"
printf '\053\016\015\012\000\000\000\000\147\240\025\153\040\000\000\000'"$body" > "$work/c314.pyc"
printf '\120\001\015\012\000\000\000\000\147\240\025\153\040\000\000\000'"$body" > "$work/pypy.pyc"
printf '\063\015\015\012' > "$work/old36.pyc"
printf '\003\363\015\012\000\000\000\000' > "$work/old27.pyc"
printf '\363\015\015\012\004\000\000\000\147\240\025\153\040\000\000\000'"$body" > "$work/badflags.pyc"
printf '\144\000\015\012\000\000\000\000\147\240\025\153\040\000\000\000'"$body" > "$work/unknown.pyc"

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for f in "$@"; do
  printf "%s\t%s\t%s\t%s\n" "$f" "$(file -b "$f")" "$(file -b --mime-type "$f")" "$(file -b -i "$f")"
done'
names=(c313 hash hash12 c38 c311 short12 c314 pypy old36 old27 badflags unknown)
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$inner" sh "${names[@]/%/.pyc}" \
    >"$work/out" 2>"$work/err"; then
  no "file runs on the fixtures: $(head -c 300 "$work/err")"
fi

declare -A desc=(
  [c313]='Byte-compiled Python module for CPython 3.13 (magic: 3571), timestamp-based, .py timestamp: Sun Dec  6 17:50:31 2026 UTC, .py size: 32 bytes'
  [hash]='Byte-compiled Python module for CPython 3.13 (magic: 3571), hash-based, check-source flag set, hash: 0x706050403020100'
  [hash12]='Byte-compiled Python module for CPython 3.13 (magic: 3571), hash-based, check-source flag unset, hash: 0x4030201'
  [c38]='Byte-compiled Python module for CPython 3.8 (magic: 3413), timestamp-based, .py timestamp: Sun Dec  6 17:50:31 2026 UTC, .py size: 32 bytes'
  [c311]='Byte-compiled Python module for CPython 3.11 (magic: 3495), timestamp-based, .py timestamp: Thu Jan  1 00:00:00 1970 UTC, .py size: -1 bytes'
  [short12]='Byte-compiled Python module for CPython 3.13 (magic: 3571), timestamp-based, .py timestamp: Sun Dec  6 17:50:31 2026 UTC,'
  [c314]='Byte-compiled Python module for CPython 3.14 or newer (magic: 3627), timestamp-based, .py timestamp: Sun Dec  6 17:50:31 2026 UTC, .py size: 32 bytes'
  [pypy]='Byte-compiled Python module for PyPy3.9 (magic: 0336), timestamp-based, .py timestamp: Sun Dec  6 17:50:31 2026 UTC, .py size: 32 bytes'
  [old36]='python 3.6 byte-compiled'
  [old27]='python 2.7 byte-compiled'
  [badflags]='data'
  [unknown]='data'
)
for n in "${names[@]}"; do
  line=$(grep -m1 "^$n.pyc"$'\t' "$work/out" || true)
  IFS=$'\t' read -r _ d m i <<<"$line"
  want_m=application/x-bytecode.python
  [[ ${desc[$n]} == data ]] && want_m=application/octet-stream
  if [[ $d == "${desc[$n]}" ]]; then ok "$n description"; else no "$n description: got '$d' want '${desc[$n]}'"; fi
  if [[ $m == "$want_m" && $i == "$want_m; charset=binary" ]]; then ok "$n MIME"; else no "$n MIME: got '$m' / '$i' want '$want_m'"; fi
done

echo "file-pyc: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
