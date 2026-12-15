#!/usr/bin/env bash
# tests/cred-setids-check.sh [BINARY] — cred setids: numeric ids, setpriv style
# (r95-q-001). Uses only the caller's own ids; root paths run solely inside an
# unprivileged user namespace (unshare -r) when one is available.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "cred-setids-check: missing binary $BX"; exit 1; }
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
# run SCRIPT: sets rc, out, err
run(){ "$BX" -c "$1" >"$d/out" 2>"$d/err"; rc=$?; out=$(<"$d/out"); err=$(<"$d/err"); }

[[ $("$BX" -c 'type -t cred' 2>/dev/null) == builtin ]] || { echo "cred-setids-check: SKIP (no cred builtin)"; exit 0; }
u=$(id -u) g=$(id -g)

if (( u != 0 )); then
  run "cred setids --ruid $u --euid $u --rgid $g --egid $g && cred status"
  [[ $rc == 0 && $out == "uid=$u gid=$g euid=$u egid=$g "* ]] \
    && ok "non-root caller may set its own ids" || no "own ids rc=$rc out=$out err=$err"
  run "cred setids --ruid 0 && echo RAN"
  [[ $rc == 64 && $out != *RAN* && $err == *'setresuid failed: Operation not permitted'* ]] \
    && ok "foreign uid fails closed with the setpriv message" || no "uid 0 rc=$rc out=$out err=$err"
  run "cred setids --egid 0 && echo RAN"
  [[ $rc == 64 && $out != *RAN* && $err == *'setresgid failed:'* ]] \
    && ok "foreign gid fails closed" || no "gid 0 rc=$rc out=$out err=$err"
  run "cred setids --groups $g --ruid $u && echo RAN"
  [[ $rc == 64 && $out != *RAN* && $err == *'setgroups failed:'* ]] \
    && ok "setgroups runs first and stops the sequence" || no "groups rc=$rc out=$out err=$err"
else
  echo "  SKIP  own-id cases (running as root)"
fi

run 'cred setids --ruid 4294967295'
[[ $rc == 2 && $err == *'invalid id for --ruid'* ]] && ok "all-ones id is refused, not read as unchanged" || no "-1 rc=$rc err=$err"
run 'cred setids --ruid 4294967296'
[[ $rc == 2 ]] && ok "out-of-range id is refused" || no "range rc=$rc err=$err"
run 'cred setids --rgid 12a'
[[ $rc == 2 ]] && ok "non-numeric id is refused" || no "12a rc=$rc err=$err"
run 'cred setids --euid 1 --euid 1'
[[ $rc == 2 && $err == *duplicate* ]] && ok "duplicate id option is refused" || no "dup rc=$rc err=$err"
run 'cred setids --groups 1,,2'
[[ $rc == 2 ]] && ok "empty group list element is refused" || no "groups rc=$rc err=$err"
run 'cred setids --groups 1 --clear-groups'
[[ $rc == 2 ]] && ok "only one groups option" || no "groups-excl rc=$rc err=$err"
run 'cred setids && echo NOOP'
[[ $rc == 0 && $out == NOOP ]] && ok "no options changes nothing" || no "noop rc=$rc out=$out err=$err"

if command -v unshare >/dev/null && timeout 5 unshare -r true 2>/dev/null; then
  ns(){ timeout 10 unshare -r "$BX" -c "$1" >"$d/out" 2>"$d/err"; rc=$?; out=$(<"$d/out"); err=$(<"$d/err"); }
  ns 'cred setids --ruid 0 --euid 0 --rgid 0 --egid 0 && cred status'
  [[ $rc == 0 && $out == 'uid=0 gid=0 euid=0 egid=0 '* ]] && ok "namespace root sets its ids" || no "ns rc=$rc out=$out err=$err"
  # unshare -r denies setgroups: the sequence must stop before the uid change.
  ns 'cred setids --clear-groups --ruid 0 && echo RAN'
  [[ $rc == 64 && $out != *RAN* && $err == *'setgroups failed:'* ]] && ok "namespace setgroups denial fails closed" || no "ns groups rc=$rc out=$out err=$err"
  ns 'cred setids --ruid 5 --euid 5 && echo RAN'
  [[ $rc == 64 && $out != *RAN* && $err == *'setresuid failed:'* ]] && ok "unmapped uid fails closed" || no "ns unmapped rc=$rc out=$out err=$err"
else
  echo "  SKIP  user namespace cases (unshare -r unavailable)"
fi

echo "cred-setids-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
