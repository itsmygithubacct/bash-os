#!/bin/bash
# r99-a1-006: passwd diagnostics start with "passwd: " as shadow-utils 4.17
# passwd prints them, without the calling shell's "bash: line N: " or
# "SCRIPT: line N: " builtin-error prefix.  Read-only: the queries name
# accounts absent from private fixture account files; nothing is written.
# Usage: tests/r99-a1-006.sh BASH
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if [[ $("$bash" --noprofile --norc -c 'type -t passwd' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no passwd builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a1-006.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
printf 'root:x:0:0:root:/root:/bin/bash\nfx:x:4200:4200::/nonexistent:/bin/bash\n' > "$d/passwd"
printf 'root:!:19000:0:99999:7:::\nfx:!:20000:0:99999:7:::\n' > "$d/shadow"
chmod 600 "$d/shadow"
export PHCLIB_PASSWD=$d/passwd PHCLIB_SHADOW=$d/shadow BPW_LOCK_DIR=$d
unset BASHOS_ACCOUNT_STATUS_DIR
snap=$(cat "$d/passwd" "$d/shadow")

# check LABEL WANT-RC WANT-FIRST-STDERR-LINE ARGS...
check() {
  local label=$1 want_rc=$2 want=$3; shift 3
  local err rc
  err=$(timeout 10 "$bash" --noprofile --norc -c 'passwd "$@"' _ "$@" 2>&1 >/dev/null </dev/null); rc=$?
  [[ $rc == "$want_rc" && ${err%%$'\n'*} == "$want" ]] \
    && ok "$label" || no "$label: rc=$rc want $want_rc, stderr=[$err]"
}
check '-S unknown user' 1 "passwd: user 'nosuch_r99' does not exist" -S nosuch_r99
check '-S invalid name' 1 'passwd: Provided user name is not a valid name' -S a/b
check 'unknown long option' 6 "passwd: unrecognized option '--bogus'" --bogus
check 'a lone word is an account' 1 "passwd: user 'zz' does not exist" zz

# The same command from a script file: no "SCRIPT: line 1: " prefix either.
printf 'passwd -S nosuch_r99\n' > "$d/script"
err=$(timeout 10 "$bash" --noprofile --norc "$d/script" 2>&1 >/dev/null </dev/null); rc=$?
[[ $rc == 1 && $err == "passwd: user 'nosuch_r99' does not exist" ]] \
  && ok 'script file' || no "script file: rc=$rc stderr=[$err]"

[[ $(cat "$d/passwd" "$d/shadow") == "$snap" ]] && ok 'fixture files unchanged' || no 'fixture files changed'
echo "r99-a1-006: $pass passed, $fail failed"
(( fail == 0 ))
