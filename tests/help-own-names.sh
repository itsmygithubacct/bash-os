#!/bin/bash
# `help NAME' and `NAME --help' call the command NAME, not by its name in the
# source ("bashNAME"); and where bashNAME is a command of its own beside NAME,
# as bashkmod is, its --help is its own.
set -u
bash=$(readlink -f "${1:?built bash}"); here=$(cd "${0%/*}/.." && pwd)
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
run() { PATH=/nonexistent /usr/bin/timeout 60 "$bash" --noprofile --norc -c "$@" </dev/null 2>&1; }

names=$(sed -nE 's/^([^#|]+)\|.*/\1/p' "$here/config/bash-loadables.list")
bad=$(run 'for n; do
    [[ $(type -t -- "$n") == builtin && $(type -t -- "bash$n") != builtin ]] || continue
    for text in "$(help -- "$n")" "$(help -m -- "$n")"; do
      [[ $text =~ (^|[^[:alnum:]_])bash"$n"([^[:alnum:]_]|$) ]] && { echo "$n"; break; }
    done
  done; echo end' help $names)
[[ $bad == end ]] && ok 'help NAME says NAME' || no "help says bashNAME for: ${bad//$'\n'/ }"
[[ $(run 'help tr') == *$'\n        tr SET1 SET2 '* ]] && ok 'help tr' || no "help tr: $(run 'help tr' | head -5)"

for n in bashbase64 bashgettext bashkmod bashlogger bashmount; do
  [[ $(run "type -t $n") == builtin ]] || continue
  own=$(run "help $n") got=$(run "$n --help"); rc=$?
  [[ $rc == 0 && $got == "$own"* && $got == *"$n"* && $got != *"Usage: ${n#bash} "* ]] && ok "$n --help is its own" || no "$n --help: status $rc, ${got:0:120}"
  got=$(run "${n#bash} --help")
  [[ $got != "$own"* && $got == *[Uu]sage:* ]] && ok "${n#bash} --help is as before" || no "${n#bash} --help: ${got:0:120}"
  got=$(run "$n --help >/dev/full"); rc=$?
  [[ $rc == 1 && $got == *'write error: No space left on device' ]] && ok "$n --help into a full disk" || no "$n --help into a full disk: status $rc, $got"
done
[[ $(run 'help kmod') == *'help bashkmod'* ]] && ok 'help kmod points to bashkmod' || no 'help kmod does not name bashkmod'
echo "help-own-names: $pass passed, $fail failed"
((fail == 0))
