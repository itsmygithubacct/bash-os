#!/usr/bin/env bash
# tests/file-markup-magic.sh [BINARY]
# r97-a5-001: troff, TeX/LaTeX, SVG and gettext catalogues are named as
# file 5.46 names them ("troff or preprocessor input, ASCII text", "LaTeX 2e
# document, ASCII text", "SVG Scalable Vector Graphics image, ASCII text",
# "GNU gettext message catalogue, ASCII text", ...), with their MIME types,
# and the rules sit in libmagic's strength order among the C, makefile and
# diff rules. The installed magic database is hidden, so the curated text
# rules answer.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-markup-magic: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-markup-magic: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-markup-magic: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-markup-magic.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=() wmime=()
fx(){ printf -- "$2" > "$work/$1"; names+=("$1"); want+=("$3"); wmime+=("$4"); }
T='troff or preprocessor input, ASCII text'
fx x.1 '.TH X 1\n.SH NAME\nx\n' "$T" text/troff
fx pp.1 'hello\n.PP\nworld\n' "$T" text/troff
fx cm.1 '.\\" comment\nx\n' "$T" text/troff
fx crlf.1 '.TH X 1\r\n.SH A\r\n' "$T, with CRLF line terminators" text/troff
fx d.tex '\\documentclass{article}\n\\begin{document}\nx\n\\end{document}\n' \
  'LaTeX 2e document, ASCII text' text/x-tex
fx old.tex '\\documentstyle{article}\n' 'LaTeX document, ASCII text' text/x-tex
fx sec.tex 'x\n\\section{A}\n' 'LaTeX document, ASCII text' text/x-tex
fx inp.tex '\\input texinfo\n' 'TeX document, ASCII text' text/x-tex
fx toc.toc '\\contentsline {section}{1}{1}\n' 'LaTeX table of contents, ASCII text' text/x-tex
fx u8.tex '\\documentclass{article}\n\303\251\n' 'LaTeX 2e document, Unicode text, UTF-8 text' text/x-tex
fx d.svg '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n' \
  'SVG Scalable Vector Graphics image, ASCII text' image/svg+xml
fx x.svg '<?xml version="1.0"?>\n<!-- c -->\n<svg xmlns="http://www.w3.org/2000/svg"/>\n' \
  'SVG Scalable Vector Graphics image, ASCII text' image/svg+xml
fx d.po 'msgid ""\nmsgstr ""\n"Content-Type: text/plain; charset=UTF-8\\n"\n\nmsgid "Hello"\nmsgstr "Hallo"\n' \
  'GNU gettext message catalogue, ASCII text' text/x-po
# Precedence: a catalogue over a unified diff, \documentclass over C++
# "namespace", the 20-line troff window, troff over a makefile rule, a
# makefile rule over troff's ".\"" comment, "namespace" over an SVG root,
# an SVG root over "template", \section over #include.
fx po-diff '# x\nmsgid "a"\n--- a\n+++ b\n@@ -1 +1 @@\nmsgstr "b"\n' \
  'GNU gettext message catalogue, ASCII text' text/x-po
fx tex-cxx 'namespace foo {\n}\n\\documentclass{a}\n' 'C++ source, ASCII text' text/x-c++
{ for ((i = 1; i < 21; i++)); do echo x; done; echo '.TH X 1'; } > "$work/tr21"
names+=(tr21); want+=('ASCII text'); wmime+=(text/plain)
{ for ((i = 1; i < 20; i++)); do echo x; done; echo '.TH X 1'; } > "$work/tr20"
names+=(tr20); want+=("$T"); wmime+=(text/troff)
fx troff-mk '.TH X 1\nall:\n' 'makefile script, ASCII text' text/x-makefile
fx svg-cxx '<svg>\nnamespace foo {\n' 'C++ source, ASCII text' text/x-c++
fx svg-tpl '<svg>\ntemplate <class T> x\n' 'SVG Scalable Vector Graphics image, ASCII text' image/svg+xml
fx tex-inc '#include <x>\n\\section{a}\n' 'LaTeX document, ASCII text' text/x-tex
# Near misses stay what they were.
fx nosvg.xml '<?xml version="1.0"?>\n<root/>\n' 'XML 1.0 document, ASCII text' text/xml
fx svg-ws ' <svg>\n' 'ASCII text' text/plain
fx msgid-only 'msgid "a"\nmsgstr "b"\n' 'ASCII text' text/plain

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

echo "file-markup-magic: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
