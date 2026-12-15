#!/usr/bin/env bash
# tests/file-source-magic.sh [BINARY]
# r99-a5-001: JavaScript, FORTRAN, Lisp, assembler, SubRip, WebVTT and
# BibTeX text are named as file 5.46 names them ("JavaScript source, ASCII
# text", "FORTRAN program, ASCII text", ...), and Windows .reg files by the
# windows binary rules ("Windows Registry text (Win2K or above)", no
# encoding added), with their MIME types. The rules sit in libmagic's
# strength order among the C, C++, PHP, TeX, diff and M3U rules. The
# installed magic database is hidden, so the curated rules answer.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-source-magic: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-source-magic: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-source-magic: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-source-magic.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=() wmime=()
fx(){ printf -- "$2" > "$work/$1"; names+=("$1"); want+=("$3"); wmime+=("$4"); }
J='JavaScript source, ASCII text' JM=application/javascript
L='Lisp/Scheme program, ASCII text' LM=text/x-lisp
A='assembler source, ASCII text' AM=text/x-asm
T='BibTeX text file, ASCII text'
fx a.js '"use strict";\nfunction f() { return 1; }\nmodule.exports = f;\n' "$J" $JM
fx single.js "'use strict';\nx\n" "$J" $JM
fx require.js 'const x = require("y");\n' "$J" $JM
fx export.js 'export function x() {}\n' "$J" $JM
fx import.js 'import a from "b";\n' "$J" $JM
fx relative.js 'import "./x";\n' "$J" $JM
fx iife.js '(async function() {})();\n' "$J" $JM
fx typeof.js 'if (typeof x !== "u") y();\n' "$J" $JM
fx a.f 'C comment line\n      PROGRAM HELLO\n      PRINT *, 1\n      END\n' 'FORTRAN program, ASCII text' text/x-fortran
fx a.lisp '(defun foo (x)\n  (* x 2))\n' "$L" $LM
fx setq.el '(setq x 1)\n' "$L" $LM
fx custom.el '(custom-set-variables x)\n' "$L" $LM
fx a.s '\t.text\n\t.globl main\nmain:\n\tmovl $0, %%eax\n\tret\n' "$A" $AM
fx asciiz.s '  .asciiz "x"\n' "$A" $AM
fx a.srt '1\n00:00:01,000 --> 00:00:02,000\nHello\n\n' 'SubRip, ASCII text' application/x-subrip
fx a.vtt 'WEBVTT\n\n00:00.000 --> 00:01.000\nHi\n' 'WebVTT subtitles, ASCII text' text/vtt
fx a.bib '@article{x,\n  title={T},\n  author={A}\n}\n' "$T" text/plain
fx upper.bib '@INPROCEEDINGS{x}\n' "$T" text/plain
fx a.bst '%% BibTeX standard bibliography x\n' 'BibTeX standard bibliography style text file, ASCII text' text/plain
fx a.reg 'Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\x]\r\n' 'Windows Registry text (Win2K or above)' text/x-ms-regedit
fx regedit4.reg 'REGEDIT4\r\n\r\n[HKEY]\r\n' 'Windows Registry text (Win95 or above)' text/x-ms-regedit
fx wine.reg 'WINE REGISTRY Version 2\n;; x\n' 'WINE registry text, version 2' text/x-wine-extension-reg
# Precedence: the JavaScript "export" rule over a "<html>" start tag, an
# <html> with attributes and no <script> loses to "function(", C++
# "using" over an import, "template" over an import of "./", a
# BibTeX entry over a C char declaration, #EXTM3U over a Lisp defun, an
# RCS diff over Lisp setq, and a Lisp defun over an assembler .text line.
fx html-export '<html>\nexport function x() {}\n' "$J" $JM
fx html-attr '<html lang="en">\n(function(){})\n' "$J" $JM
fx html-script '<html lang="en">\n<script>\n(function(){})\n' 'HTML document, ASCII text' text/html
fx html-doctype '<!doctype html>\nexport function x() {}\n' 'HTML document, ASCII text' text/html
fx js-using 'using namespace std;\nimport a from "b";\n' 'C++ source, ASCII text' text/x-c++
fx js-tpl 'template <class T>\nimport "./x";\n' 'C++ source, ASCII text' text/x-c++
fx bib-char '@article{x}\nchar *x;\n' "$T" text/plain
fx m3u-lisp '#EXTM3U\n(defun x)\n' 'M3U playlist, ASCII text' audio/x-mpegurl
fx rcs-lisp 'Index: x\n(setq x)\n' 'RCS/CVS diff output, ASCII text' text/x-diff
fx lisp-asm '(defun x)\n.text\n' "$L" $LM
# Near misses stay what they were.
fx f-other 'C x\nX\n' 'ASCII text' text/plain
fx f-nospace 'C\n' 'ASCII text' text/plain
fx srt-2 '2\n00:00:01,000 --> 00:00:02,000\n' 'ASCII text' text/plain
fx vtt-nocue 'WEBVTT\nfoo\n' 'ASCII text' text/plain
fx bib-space ' @inproceedings{x}\n' 'ASCII text' text/plain
fx reg-far 'REGEDITabcd\n' 'ASCII text' text/plain
fx reg-lf 'Windows Registry Editor Version 5.00\n\n' 'ASCII text' text/plain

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

echo "file-source-magic: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
