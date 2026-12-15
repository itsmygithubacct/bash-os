#!/usr/bin/env bash
# tests/file-zip-documents.sh [BINARY]
# r98-a5-001: Zip-based documents are named as file 5.46 names them:
# OpenDocument and EPUB by their stored "mimetype" member ("OpenDocument
# Text", "EPUB document"), Office Open XML by its member names ("Microsoft
# Word 2007+"), with their MIME types. They used to be "Zip archive data,
# made by ...". The installed magic database is hidden, so the curated
# table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-zip-documents: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-zip-documents: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-zip-documents: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-zip-documents.XXXXXX")
trap 'rm -rf "$work"' EXIT

# le VALUE BYTES: VALUE little-endian.
le(){ local s='' i; for ((i = 0; i < $2; i++)); do s+=$(printf '\\%03o' $(($1 >> (8 * i) & 255))); done; printf "$s"; }
# zipw OUT NAME DATA [NAME DATA]...: a stored Zip archive (CRCs left 0),
# every member dated 2020-01-01 00:00, as Python's zipfile writes it.
zipw(){
  local out=$1 nm dt off=0 cnt=0
  shift
  : > "$out"; : > "$out.cd"
  while (($#)); do
    nm=$1 dt=$2; shift 2
    { printf 'PK\003\004'; le 20 2; le 0 2; le 0 2; le 0 2; le 20513 2; le 0 4
      le ${#dt} 4; le ${#dt} 4; le ${#nm} 2; le 0 2; printf '%s%s' "$nm" "$dt"; } >> "$out"
    { printf 'PK\001\002'; le 788 2; le 20 2; le 0 2; le 0 2; le 0 2; le 20513 2; le 0 4
      le ${#dt} 4; le ${#dt} 4; le ${#nm} 2; le 0 2; le 0 2; le 0 2; le 0 2; le $((0100600 << 16)) 4
      le $off 4; printf '%s' "$nm"; } >> "$out.cd"
    off=$((off + 30 + ${#nm} + ${#dt})); cnt=$((cnt + 1))
  done
  local cds; cds=$(stat -c %s "$out.cd")
  cat "$out.cd" >> "$out"; rm -f "$out.cd"
  { printf 'PK\005\006'; le 0 2; le 0 2; le $cnt 2; le $cnt 2; le "$cds" 4; le $off 4; le 0 2; } >> "$out"
}

names=() want=() wmime=()
fx(){ names+=("$1"); want+=("$2"); wmime+=("$3"); }
ODF=application/vnd.oasis.opendocument
OX=application/vnd.openxmlformats-officedocument
CT=('[Content_Types].xml' '<Types/>' '_rels/.rels' '<Relationships/>')

zipw "$work/a.odt" mimetype $ODF.text content.xml '<x/>'
fx a.odt 'OpenDocument Text' $ODF.text
zipw "$work/a.ods" mimetype $ODF.spreadsheet content.xml '<x/>'
fx a.ods 'OpenDocument Spreadsheet' $ODF.spreadsheet
zipw "$work/a.ott" mimetype $ODF.text-template content.xml '<x/>'
fx a.ott 'OpenDocument Text Template' $ODF.text-template
zipw "$work/a.epub" mimetype application/epub+zip
fx a.epub 'EPUB document' application/epub+zip
zipw "$work/a.sxw" mimetype application/vnd.sun.xml.writer content.xml '<x/>'
fx a.sxw 'OpenOffice.org 1.x Writer document' application/vnd.sun.xml.writer
zipw "$work/other" mimetype application/x-foo x y
fx other 'Zip data (MIME type "application/x-foo"?)' application/zip
zipw "$work/a.docx" "${CT[@]}" word/document.xml '<w:document/>'
fx a.docx 'Microsoft Word 2007+' $OX.wordprocessingml.document
zipw "$work/a.pptx" "${CT[@]}" ppt/presentation.xml '<p/>'
fx a.pptx 'Microsoft PowerPoint 2007+' $OX.presentationml.presentation
zipw "$work/a.xlsx" xl/workbook.xml '<w/>'
fx a.xlsx 'Microsoft Excel 2007+' $OX.spreadsheetml.sheet
# After a package part, msooxml searches on from 56 bytes past each Zip
# header it finds, so with members this small it names the second, fourth
# and sixth members, and says "Microsoft OOXML" when the third search
# finds no header.
zipw "$work/word-at-2" '[Content_Types].xml' '<Types/>' word/d.xml '<w/>'
fx word-at-2 'Microsoft Word 2007+' $OX.wordprocessingml.document
zipw "$work/word-at-4" '[Content_Types].xml' '<Types/>' f2 x f3 x word/d.xml '<w/>'
fx word-at-4 'Microsoft Word 2007+' $OX.wordprocessingml.document
zipw "$work/word-at-5" '[Content_Types].xml' '<Types/>' f2 x f3 x f4 x word/d.xml '<w/>'
fx word-at-5 'Microsoft OOXML' application/octet-stream

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

zipw "$work/plain.zip" a.txt hello b.txt x
zipw "$work/word-at-3" '[Content_Types].xml' '<Types/>' f2 x word/d.xml '<w/>'
# msooxml adds 49 to the first member's compressed size unsigned, so a
# size of 0xFFFFFFCF or more points past the file, not back to its start.
for c in 4294967247 4294967264 4294967295; do
  zipw "$work/csize-$c" '[Content_Types].xml' '<Types/>' word/d.xml '<w/>'
  le $c 4 | dd of="$work/csize-$c" bs=1 seek=18 conv=notrunc status=none
done
inner='PATH=
for f in "$@"; do printf "%s\t%s\t%s\n" "$f" "$(file -b "$f")" "$(file -b --mime-type "$f")"; done'
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$inner" sh "${names[@]}" plain.zip word-at-3 csize-4294967247 csize-4294967264 csize-4294967295 \
    >"$work/out" 2>"$work/err"; then
  no "file runs on the fixtures: $(head -c 300 "$work/err")"
fi

for i in "${!names[@]}"; do
  n=${names[i]}
  line=$(grep -m1 "^$n"$'\t' "$work/out" || true)
  IFS=$'\t' read -r _ d m <<<"$line"
  if [[ $d == "${want[i]}" && $m == "${wmime[i]}" ]]; then ok "$n: $d ($m)"
  else no "$n: got '$d' ($m) want '${want[i]}' (${wmime[i]})"; fi
done
# Near misses stay Zip archives: no mimetype member, a Word part as the
# third member, which msooxml's search steps over, and a package part whose
# compressed size sends msooxml's search past the end of the file.
for n in plain.zip word-at-3 csize-4294967247 csize-4294967264 csize-4294967295; do
  line=$(grep -m1 "^$n"$'\t' "$work/out" || true)
  IFS=$'\t' read -r _ d m <<<"$line"
  if [[ $d == 'Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Jan 01 2020 00:00:00, '* &&
        $m == application/zip ]]; then ok "$n: $d ($m)"
  else no "$n: got '$d' ($m) want 'Zip archive data, made by ...' (application/zip)"; fi
done

echo "file-zip-documents: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
