#!/usr/bin/env bash
# tests/file-xml-documents.sh [BINARY]
# r98-a5-003: after an XML declaration, an XHTML doctype or an html element
# with a namespace makes the file "XHTML document text (version 1.0), ASCII
# text" with MIME type application/xhtml+xml, as in file 5.46's database,
# and a sitemap, PEF or OpenStreetMap root element is named too. The rule
# sits between the SVG rule and the generic "XML 1.0 document" one. The
# installed magic database is hidden, so the curated rules answer.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-xml-documents: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-xml-documents: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-xml-documents: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-xml-documents.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=() wmime=()
fx(){ printf -- "$2" > "$work/$1"; names+=("$1"); want+=("$3"); wmime+=("$4"); }
X='XHTML document text (version 1.0)'
XH=application/xhtml+xml
fx a.xhtml '<?xml version="1.0"?>\n<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "x">\n<html xmlns="http://www.w3.org/1999/xhtml"></html>\n' \
  "$X $X, ASCII text" $XH
fx doctype '<?xml version="1.0"?>\n<!DOCTYPE html>\n<html></html>\n' "$X, ASCII text" $XH
fx xmlns "<?xml version='1.1'?>\n<html xmlns='x'/>\n" 'XHTML document text (version 1.1), ASCII text' $XH
fx case '<?xml version="1.0"?>\n<!doctype   HTML>\n' "$X, ASCII text" $XH
fx crlf '<?xml version="1.0"?>\r\n<html xmlns="x"/>\r\n' "$X, ASCII text, with CRLF line terminators" $XH
fx utf8 '<?xml version="1.0"?>\n<html xmlns="x">\303\251</html>\n' "$X, Unicode text, UTF-8 text" $XH
fx bom '\357\273\277<?xml version="1.0"?>\n<html xmlns="x"/>\n' "$X, Unicode text, UTF-8 (with BOM) text" $XH
fx sitemap '<?xml version="1.0"?>\n<urlset xmlns="x"></urlset>\n' 'XML Sitemap document, ASCII text' application/xml-sitemap
fx osm '<?xml version="1.0"?>\n<osm version="0.6"/>\n' 'OpenStreetMap XML data, ASCII text' text/plain
fx sitemap-xhtml '<?xml version="1.0"?>\n<urlset/>\n<!DOCTYPE html>\n' \
  "XML Sitemap document text $X, ASCII text" application/xml-sitemap
# SVG outranks XHTML; a doctype without a blank, an html element without a
# namespace and a doctype past the 4096-byte window are plain XML.
fx svg '<?xml version="1.0"?>\n<!DOCTYPE html>\n<svg/>\n' 'SVG Scalable Vector Graphics image, ASCII text' image/svg+xml
fx nospace '<?xml version="1.0"?>\n<!doctypehtml>\n' 'XML 1.0 document, ASCII text' text/xml
fx html '<?xml version="1.0"?>\n<html>\n' 'XML 1.0 document, ASCII text' text/xml
fx far "<?xml version=\"1.0\"?>\n$(printf '%4100s' '')<html xmlns=\"x\"/>\n" \
  'XML 1.0 document, ASCII text, with very long lines (4117)' text/xml

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for f in "$@"; do printf "%s\t%s\t%s\n" "$f" "$(file -b "$f")" "$(file -b --mime-type "$f")"; done'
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
  IFS=$'\t' read -r _ d m <<<"$line"
  if [[ $d == "${want[i]}" && $m == "${wmime[i]}" ]]; then ok "$n: $d ($m)"
  else no "$n: got '$d' ($m) want '${want[i]}' (${wmime[i]})"; fi
done

echo "file-xml-documents: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
