#!/usr/bin/env bash
# tests/file-mail-python-magic.sh [BINARY]
# r96-a2-003: RFC822 mail, news and mbox files and Python modules without
# "#!" are named as file 5.46 names them ("news or mail, ASCII text",
# "Mailbox text, 1st line ...", "Python script, ASCII text executable", ...),
# with their MIME types, and the rules sit in libmagic's strength order
# among the other text rules. The installed magic database is hidden, so
# the curated text rules answer.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-mail-python-magic: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-mail-python-magic: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-mail-python-magic: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-mail-python-magic.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=() wmime=()
fx(){ printf -- "$2" > "$work/$1"; names+=("$1"); want+=("$3"); wmime+=("$4"); }
P='Python script, ASCII text executable'
M='news or mail, ASCII text'
fx m.eml 'From: a@b\nTo: c@d\nSubject: x\n\nbody\n' "$M" message/rfc822
fx to.eml 'To: x\n' "$M" message/rfc822
fx recv.eml 'Received: from x\nFrom: y\n' 'RFC 822 mail, ASCII text' message/rfc822
fx deliv.eml 'Delivered-To: x\n' 'SMTP mail, ASCII text' message/rfc822
fx mime.eml 'MIME-Version: 1.0\n' 'MIME entity, ASCII text' text/plain
fx path 'Path: a!b\n' 'news, ASCII text' message/news
fx rnews '#! rnews 100\n' 'batched news, ASCII text' message/rfc822
fx mbox 'From x Mon\nbody\n' 'Mailbox text, 1st line "From x Mon"' application/mbox
fx mod.py 'import os\ndef f():\n    pass\n' "$P" text/x-script.python
fx init.py 'class A:\n    def __init__(self):\n        pass\n' "$P" text/x-script.python
fx main.py 'if __name__ == "__main__":\n    x\n' "$P" text/x-script.python
fx main1.py "if __name__ == '__main__':\n    x\n" "$P" text/plain
fx cls.py 'class A(object):\n    x = 1\n' "$P" text/x-script.python
fx try.py 'try:\n    x\nexcept ValueError:\n    y\n' "$P" text/x-script.python
fx from.py 'from os import path\n' "$P" text/x-script.python
fx doc.py '"""Doc."""\nx = 1\n' "$P" text/plain
fx u8.py 'def f():\n    return "\303\251"\n' 'Python script, Unicode text, UTF-8 text executable' text/x-script.python
# Precedence: a unified diff over "Subject:", C++ "namespace" over "To:",
# "To:" over \documentclass, \documentstyle over "To:", a mail header over
# #include, #include over a "def", "class" over \setlength, a makefile rule
# over "from ... import", and "from ... import" over troff.
fx subj-diff 'Subject: x\n--- a\n+++ b\n@@ -1 +1 @@\n' \
  'unified diff output text, 1st line "Subject: x", 2nd line "--- a", 3rd line "+++ b", ASCII text' text/x-diff
fx to-cxx 'To: x\nnamespace a {\n' 'C++ source, ASCII text' text/x-c++
fx to-tex2e 'To: x\n\\documentclass{a}\n' "$M" message/rfc822
fx to-tex 'To: x\n\\documentstyle{a}\n' 'LaTeX document, ASCII text' text/x-tex
fx mail-c 'From: x\n#include <stdio.h>\n' "$M" message/rfc822
fx py-inc 'def f():\n    pass\n#include <x>\n' 'C source, ASCII text' text/x-c
fx cls-set 'class A:\n\\setlength{x}\n' "$P" text/x-script.python
fx py-mk 'from os import path\nall:\n' 'makefile script, ASCII text' text/x-makefile
fx py-troff 'from os import path\n.TH X 1\n' "$P" text/x-script.python
# Near misses stay plain text.
fx imp-as.py 'import numpy as np\n' 'ASCII text' text/plain
fx from-in 'Note From: x\n' 'ASCII text' text/plain
# The "except ...:$" and "):$" rules do not match before a CR.
fx crlf.py 'def f():\r\n    pass\r\n' 'ASCII text, with CRLF line terminators' text/plain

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

echo "file-mail-python-magic: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
