#!/bin/bash
# r98-a6-010: gzip -d on a name without a known suffix. GNU gzip sets
# status 2 only together with the "unknown suffix -- ignored" warning: -q
# (or -r without -v) skips the file silently with status 0, and -v warns
# with status 2 even under -r. gzip -dq exited 2 and gzip -drv exited 0.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a6-010.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t gzip) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no gzip builtin'; exit 0
fi
cd "$d" || exit 1
G() {   # OPTION... TARGET -> "stderr|rc=N", with the plain file kept
  rm -rf t a.txt; mkdir t; echo hi > t/a.txt; echo hi > a.txt
  local out
  out=$("$bash" --noprofile --norc -c 'PATH=; gzip "$@"; echo "rc=$?"' gzip "$@" 2>&1)
  [[ -f a.txt && -f t/a.txt ]] || out+=' (file removed)'
  printf '%s' "${out//$'\n'/|}"
}
check() {   # EXPECTED OPTION... TARGET
  local want=$1 got; shift
  got=$(G "$@")
  [[ $got == "$want" ]] && ok "gzip $* -> $want" || no "gzip $*: [$got], want [$want]"
}
warn='gzip: a.txt: unknown suffix -- ignored|rc=2'
check 'rc=0' -dq a.txt
check 'rc=0' -dqf a.txt
check 'rc=0' -d --quiet a.txt
check "$warn" -d a.txt
check "$warn" -dv a.txt
check "$warn" -dqv a.txt
check 'rc=0' -dr t
check 'rc=0' -drq t
check 'gzip: t/a.txt: unknown suffix -- ignored|rc=2' -drv t
# A quiet skip does not hide a later real error's status.
check 'gzip: missing.gz: No such file or directory|rc=1' -dq a.txt missing.gz

echo "r98-a6-010: $pass passed, $fail failed"
(( fail == 0 ))
