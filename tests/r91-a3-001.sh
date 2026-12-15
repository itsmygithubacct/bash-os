#!/usr/bin/env bash
# r91-a3-001: grep and sed reject a character class written without its outer
# brackets ("[:space:]" for "[[:space:]]") like GNU grep 3.x and sed 4.9:
# "character class syntax is [[:space:]], not [:space:]", grep exit 2, sed
# exit 4. Bracket sets that only look similar ("[:a]", "[:]", "[:a-z:]",
# "[]:alpha:]", "[[:alpha:]:]", an escaped "\[") are still ordinary.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r91-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
msg='character class syntax is [[:space:]], not [:space:]'
printf 'a c\nxyz\n:\n' > "$d/in"

# check TOOL WANT_RC WANT_OUTPUT ARG... (stdout and stderr together)
check() {
  local tool=$1 want_rc=$2 want=$3 out rc; shift 3
  if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t "$1") == builtin ]]' _ "$tool"; then
    echo "  SKIP  no $tool builtin"; return
  fi
  out=$("$bash" --noprofile --norc -c 'PATH=; cd "$1" || exit 9; shift; "$@" 2>&1' _ "$d" "$tool" "$@")
  rc=$?
  if [[ $rc == "$want_rc" && $out == "$want" ]]; then ok "$tool $*"
  else no "$tool $* -> rc=$rc '${out//$'\n'/|}' (want rc=$want_rc '${want//$'\n'/|}')"; fi
}

# diagnosed
check grep 2 "grep: $msg" '[:space:]' in
check grep 2 "grep: $msg" -E 'x[:alpha:]' in
check grep 2 "grep: $msg" -c '[:digit:]' in
check grep 2 "grep: $msg" '[^:alpha:]' in
check grep 2 "grep: $msg" -e a -e '[:foo:]' in
check grep 2 "grep: $msg" -E '(a|[:b:])' in
check sed 4 "sed: $msg" 's/[:alpha:]/X/' in
check sed 4 "sed: $msg" -n '/[:space:]/p' in
check sed 4 "sed: $msg" -E -e p -e 's/x[:alpha:]+//' in
# ordinary bracket expressions
check grep 0 $'a c\n:' '[:a]' in
check grep 0 ':' '[:]' in
check grep 0 ':' '[::]' in
check grep 0 $'a c\nxyz\n:' '[:a-z:]' in
check grep 0 $'a c\n:' '[]:alpha:]' in
check grep 0 $'a c\nxyz\n:' '[[:alpha:]:]' in
check grep 0 $'a c\n:' '[:[.a.]:]' in
check grep 1 '' '\[:alpha:]' in
check grep 1 '' -F '[:alpha:]' in
check sed 0 $'X c\nxyz\nX' 's/[:a]/X/' in
check sed 0 $'a c\nxyz\n:' 's/[[:space:]]//2' in

echo "r91-a3-001: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
