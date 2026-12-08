#!/bin/bash
# r97-a1-001: prlimit COMMAND exits 1 and does not run COMMAND when the
# limit cannot be set, with util-linux 2.41's "failed to set the RES
# resource limit" wording; 126 would read as "not executable". --pid
# keeps rc 1 with the same wording. An ordinary user cannot raise the
# hard NOFILE limit, so the refusal needs no privilege.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable prlimit 2>/dev/null; [[ $(type -t prlimit) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no prlimit builtin'; exit 0
fi
P() { timeout 10 "$bash" --noprofile --norc -c 'enable prlimit 2>/dev/null; prlimit "$@"' prlimit "$@"; }
if [[ $(id -u) == 0 ]] || [[ $(ulimit -Hn) == unlimited ]]; then
  echo 'SKIP: hard NOFILE can be raised here (root or unlimited)'; exit 0
fi
h=$(ulimit -Hn); want=$((h + 1))
msg='prlimit: failed to set the NOFILE resource limit: Operation not permitted'

out=$(P --nofile=$want:$want "$bash" --noprofile --norc -c 'echo COMMAND-RAN' 2>&1); rc=$?
[[ $rc == 1 ]] && ok "hard raise refused: rc 1" || no "hard raise refused: rc $rc (want 1)"
[[ $out != *COMMAND-RAN* ]] && ok "hard raise refused: command not run" || no "command ran: $out"
[[ $out == "$msg" ]] && ok "hard raise refused: util-linux wording" || no "wording: $out"

out=$(P --nofile=$want "$bash" --noprofile --norc -c 'echo COMMAND-RAN' 2>&1); rc=$?
[[ $rc == 1 && $out == "$msg" ]] && ok "soft above hard: rc 1, wording" || no "soft above hard: rc $rc out $out"

out=$(P --pid $$ --nofile=$want:$want 2>&1); rc=$?
[[ $rc == 1 && $out == "$msg" ]] && ok "--pid refusal: rc 1, wording" || no "--pid refusal: rc $rc out $out"

out=$(P --nofile=$h:$h "$bash" --noprofile --norc -c 'echo COMMAND-RAN; exit 7' 2>&1); rc=$?
[[ $rc == 7 && $out == COMMAND-RAN ]] && ok "allowed limit: command runs, its status kept" || no "allowed limit: rc $rc out $out"

out=$(P --nofile=$h:$h /nonexistent/r97-a1-001 2>&1); rc=$?
[[ $rc == 127 ]] && ok "missing command still rc 127" || no "missing command: rc $rc out $out"

echo "r97-a1-001: $pass passed, $fail failed"
[[ $fail == 0 ]]
