#!/usr/bin/env bash
# tests/file-text-magic.sh [BINARY]
# r96-a2-003: C source, makefiles and diffs are named as file 5.46 names
# them ("C source, ASCII text", "makefile script, ASCII text", "unified diff
# output text, 1st line ...", ...), with their MIME types, and the rules
# apply in libmagic's order. The installed magic database is hidden, so the
# curated text rules answer.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-text-magic: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-text-magic: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-text-magic: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-text-magic.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=() wmime=()
fx(){ printf -- "$2" > "$work/$1"; names+=("$1"); want+=("$3"); wmime+=("$4"); }
fx c.c '#include <stdio.h>\nint main(void){return 0;}\n' 'C source, ASCII text' text/x-c
fx Makefile 'all:\n\techo hi\n' 'makefile script, ASCII text' text/x-makefile
fx p.diff 'diff -u a b\n--- a\n+++ b\n@@ -1 +1 @@\n-a\n+b\n' \
  'unified diff output text, 1st line "diff -u a b", 2nd line "--- a", 3rd line "+++ b", ASCII text' text/x-diff
fx q.diff '--- a\n+++ b\n@@ -1 +1 @@\n-a\n+b\n' 'unified diff output, ASCII text' text/x-diff
fx crlf.diff 'diff -u a b\r\n--- a\r\n+++ b\r\n@@ -1 +1 @@\r\n' \
  'unified diff output text, 1st line "diff -u a b", 2nd line "", 3rd line "--- a", ASCII text, with CRLF line terminators' text/x-diff
fx tab.diff 'x\ty\n--- a\n+++ b\n@@ -1 +1 @@\n' \
  'unified diff output text, 1st line "x\011y", 2nd line "--- a", 3rd line "+++ b", ASCII text' text/x-diff
fx d.diff 'diff -r a b\nOnly in a: x\n' 'diff output, ASCII text' text/x-diff
fx ctx.diff '*** a\n--- b\n***************\n' 'context diff output, ASCII text' text/x-diff
fx rcs.diff 'Index: x\nfoo\n' 'RCS/CVS diff output, ASCII text' text/x-diff
fx ifdef.h 'x\n#ifdef A\n#endif\n' 'C source, ASCII text' text/x-c
fx ext.c 'extern int x;\n' 'C source, ASCII text' text/x-c
fx u.c '#include <x.h>\nint main(void)\n{\n  puts("\303\251");\n}\n' 'C source, Unicode text, UTF-8 text' text/x-c
fx n.cc '#include <x>\nnamespace foo {\n}\n' 'C++ source, ASCII text' text/x-c++
fx objc.m '#include <a.h>\n#import <b.h>\n' 'Objective-C source, ASCII text' text/x-objective-c
fx A.java 'public class A { public static void main(String[] a){} }\n' 'Java source, ASCII text' text/x-java
fx bsd.mk '.include <bsd.prog.mk>\n' 'BSD makefile script, ASCII text' text/x-makefile
fx am 'SUBDIRS = a b\n' 'automake makefile script, ASCII text' text/x-makefile
# Precedence: #include over a makefile rule, a makefile rule over extern,
# "diff " over extern, a unified diff over #include.
fx mk-inc 'all:\n\tcc x.c\n#include <stdio.h>\n' 'C source, ASCII text' text/x-c
fx mk-ext 'all:\n\techo\nextern int x;\n' 'makefile script, ASCII text' text/x-makefile
fx diff-ext 'diff a b\nextern int x;\n' 'diff output, ASCII text' text/x-diff
fx u-inc '--- a\n+++ b\n@@ -1 +1 @@\n#include <x>\n' 'unified diff output, ASCII text' text/x-diff
# Near misses stay plain text.
fx indent ' #include <x>\n' 'ASCII text' text/plain
fx decl 'static char *p;\n' 'ASCII text' text/plain
fx xdiff 'x diff a b\n' 'ASCII text' text/plain
{ for ((i = 1; i < 100; i++)); do echo x; done; echo all:; } > "$work/mk-line100"
names+=(mk-line100); want+=('ASCII text'); wmime+=(text/plain)
{ for ((i = 1; i < 99; i++)); do echo x; done; echo all:; } > "$work/mk-line99"
names+=(mk-line99); want+=('makefile script, ASCII text'); wmime+=(text/x-makefile)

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

echo "file-text-magic: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
