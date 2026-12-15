#!/bin/bash
# r97-a1-002: chrt -p prints the "current runtime parameter" line only for
# SCHED_OTHER and SCHED_BATCH (and SCHED_DEADLINE), as util-linux 2.41
# does; a SCHED_IDLE process shows just its policy and priority, although
# the kernel reports a slice for it too. Lowering one's own policy to
# SCHED_IDLE or SCHED_BATCH needs no privilege.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable chrt 2>/dev/null; [[ $(type -t chrt) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no chrt builtin'; exit 0
fi
# show POLICY-OPTION: start a shell under that policy and let it print its own.
show() {
  timeout 10 "$bash" --noprofile --norc -c 'enable chrt 2>/dev/null
    chrt "$1" 0 "$0" --noprofile --norc -c "enable chrt 2>/dev/null; chrt -p \$\$"' "$bash" "$1" 2>&1 |
    sed -E 's/^pid [0-9]+/pid N/'
}

out=$(show -i)
want="pid N's current scheduling policy: SCHED_IDLE
pid N's current scheduling priority: 0"
[[ $out == "$want" ]] && ok "SCHED_IDLE: policy and priority only" || no "SCHED_IDLE:
$out"

# The runtime line stays for SCHED_BATCH / SCHED_OTHER whenever the
# kernel reports one (sched_getattr may not on old kernels).
out=$(show -b)
[[ $out == "pid N's current scheduling policy: SCHED_BATCH
pid N's current scheduling priority: 0"* ]] && ok "SCHED_BATCH: policy and priority" || no "SCHED_BATCH:
$out"
if [[ $out == *runtime* ]]; then
  [[ $out == *"pid N's current runtime parameter: "[1-9]* ]] && ok "SCHED_BATCH: runtime line kept" || no "SCHED_BATCH runtime: $out"
else
  ok "SCHED_BATCH: kernel reports no runtime (skip)"
fi
out=$(show -o)
[[ $out == "pid N's current scheduling policy: SCHED_OTHER"* ]] && ok "SCHED_OTHER: policy" || no "SCHED_OTHER:
$out"

echo "r97-a1-002: $pass passed, $fail failed"
[[ $fail == 0 ]]
