#!/usr/bin/env bash
# tests/file-zip-short-read.sh [BINARY]
# r99 file batch, review F1: a Zip whose central directory does not give
# the details (here: one with an archive comment) is summarised from the
# local header's version (offset 4) and method (offset 8). Read short of
# 50 bytes, as with -P bytes=4..49 or a truncated file, the summary read
# those bytes past the end of the read and printed stale buffer contents
# ("compression method=48830"). file 5.46 calls such a read "data". The
# installed magic database is hidden, so the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-zip-short-read: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-zip-short-read: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-zip-short-read: SKIP (no bwrap)"; exit 0; }
command -v python3 >/dev/null || { echo "file-zip-short-read: SKIP (no python3)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-zip-short-read.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Tiny archives: one stored member and one deflated member, each with a
# comment, and one stored member without a comment (detailed summary).
python3 -I - "$work" <<'EOF' || { echo "file-zip-short-read: FAIL python3 zipfile"; exit 1; }
import sys, zipfile
d = sys.argv[1]
for name, comment, method in (("c.zip", b"hi", zipfile.ZIP_STORED),
                              ("d.zip", b"hi", zipfile.ZIP_DEFLATED),
                              ("p.zip", b"", zipfile.ZIP_STORED)):
    with zipfile.ZipFile(f"{d}/{name}", "w") as z:
        z.comment = comment
        z.writestr(zipfile.ZipInfo("a.txt", (2020, 1, 1, 0, 0, 0)), "hello" * 20, compress_type=method)
EOF
head -c 6 "$work/c.zip" > "$work/t6"
head -c 49 "$work/c.zip" > "$work/t49"

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

# Each line: LABEL<TAB>DESC<TAB>MIME. A large file is read first so the
# read buffer holds stale bytes when a short read follows.
inner='PATH=
r(){ local l=$1; shift; printf "%s\t%s\t%s\n" "$l" "$(file -b "$@")" "$(file -b --mime-type "$@")"; }
for f in c.zip d.zip; do
  for b in 4 5 6 7 8 9 10 49; do x=$(file -b p.zip); r "$f@$b" -P bytes=$b "$f"; done
  r "$f@50" -P bytes=50 "$f"; r "$f" "$f"
done
r p.zip p.zip
r t6 t6; r t49 t49
printf "stdin-t6\t%s\n" "$(file -b - < t6)"'
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$inner" \
    >"$work/out" 2>"$work/err"; then
  no "file runs on the fixtures: $(head -c 300 "$work/err")"
fi
[[ -s $work/err ]] && no "stderr: $(head -c 300 "$work/err")"

S='Zip archive data, at least v2.0 to extract, compression method='
want(){
  local line d m
  line=$(awk -F'\t' -v k="$1" '$1 == k { print; exit }' "$work/out")
  IFS=$'\t' read -r _ d m <<<"$line"
  if [[ $d == "$2" && ( -z ${3:-} || $m == "$3" ) ]]; then ok "$1: $d${3:+ ($m)}"
  else no "$1: got '$d' ($m) want '$2'${3:+ ($3)}"; fi
}
for f in c.zip d.zip; do
  for b in 4 5 6 7 8 9 10 49; do want "$f@$b" data application/octet-stream; done
done
want c.zip@50 "${S}store" application/zip
want c.zip "${S}store" application/zip
want d.zip@50 "${S}deflate" application/zip
want d.zip "${S}deflate" application/zip
want p.zip 'Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Jan 01 2020 00:00:00, uncompressed size 100, method=store' application/zip
want t6 data application/octet-stream
want t49 data application/octet-stream
want stdin-t6 data

echo "file-zip-short-read: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
