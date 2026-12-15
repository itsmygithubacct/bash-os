#!/usr/bin/env bash
# tests/file-script-magic.sh [BINARY]
# r98-a5-002: PHP scripts, DOS batch files, M3U playlists and m4 macro files
# are named as file 5.46 names them ("PHP script, ASCII text", "DOS batch
# file, ASCII text, with CRLF line terminators", "M3U playlist, ASCII text",
# "M4 macro processor script, ASCII text"), with their MIME types, and the
# rules sit in libmagic's strength order among the C, C++, TeX and diff
# rules. The installed magic database is hidden, so the curated text rules
# answer.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-script-magic: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-script-magic: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-script-magic: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-script-magic.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=() wmime=()
fx(){ printf -- "$2" > "$work/$1"; names+=("$1"); want+=("$3"); wmime+=("$4"); }
P='PHP script, ASCII text'
B='DOS batch file, ASCII text'
M='M4 macro processor script, ASCII text'
fx a.php '<?php\necho "hi";\n?>\n' "$P" text/x-php
fx upper.php '<?PHP echo 1;\n' "$P" text/x-php
fx short.php '<?\necho 1;\n' "$P" text/x-php
fx crlf.php '<?\r\necho 1;\r\n' "$P, with CRLF line terminators" text/x-php
fx a.bat '@echo off\r\necho hi\r\n' "$B, with CRLF line terminators" text/x-msdos-batch
fx upper.bat '@ECHO   OFF\n' "$B" text/x-msdos-batch
fx rem.bat '@rem x\n' "$B" text/x-msdos-batch
fx set.bat '@set x=1\n' "$B" text/x-msdos-batch
fx a.m3u '#EXTM3U\n#EXTINF:1,x\nx.mp3\n' 'M3U playlist, ASCII text' audio/x-mpegurl
fx a.m4 "dnl comment\ndefine(\`x', \`y')\n" "$M" text/x-m4
fx ac.m4 'x\nAC_DEFUN([X], [y])\n' "$M" text/x-m4
fx utf8.php '<?php echo "\303\251";\n' 'PHP script, Unicode text, UTF-8 text' text/x-php
# Precedence: C++ "namespace" over "<?php", "<?php" over "template";
# \setlength over AC_DEFUN, AC_DEFUN over #include; #include over "dnl ";
# a "diff " line over "dnl ", "dnl " over a C char declaration, which is
# over "<?" and a line end; the float rule over a batch file; #EXTM3U
# over a C struct.
fx php-ns '<?php\nnamespace Foo {\n' 'C++ source, ASCII text' text/x-c++
fx php-tpl '<?php\ntemplate <x> y\n' "$P" text/x-php
fx ac-tex '\\setlength\nAC_DEFUN([x])\n' 'LaTeX document, ASCII text' text/x-tex
fx ac-inc '#include <x>\nAC_DEFUN([x])\n' "$M" text/x-m4
fx m4-inc '#include <x>\ndnl x\n' 'C source, ASCII text' text/x-c
fx m4-diff 'diff a b\ndnl x\n' 'diff output, ASCII text' text/x-diff
fx m4-char 'char *x;\ndnl x\n' "$M" text/x-m4
fx php-char '<?\nchar *x;\n' 'C source, ASCII text' text/x-c
fx bat-float '@rem\nfloat *x;\n' 'C source, ASCII text' text/x-c
fx m3u-struct '#EXTM3U\nstruct foo\n' 'M3U playlist, ASCII text' audio/x-mpegurl
# Near misses stay what they were.
fx php-space ' <?php\n' 'ASCII text' text/plain
fx bat-on '@echo on\n' 'ASCII text' text/plain
fx bat-noat 'echo off\n' 'ASCII text' text/plain
fx bat-nospace '@echooff\n' 'ASCII text' text/plain
fx m3u-2space '  #EXTM3U\n' 'ASCII text' text/plain
fx m4-indent '  dnl x\n' 'ASCII text' text/plain
fx ac-nobracket 'AC_DEFUN(X)\n' 'ASCII text' text/plain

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

echo "file-script-magic: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
