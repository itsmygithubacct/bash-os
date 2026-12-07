#!/usr/bin/env bash
# r88-a3-003: a read error on awk input is not end of file.
# The record loop exits 2 and skips END. getline returns -1, so a
# script can tell the error from end of file, and keeps running.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r88-a3-003.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi

cd "$d" || exit 1
printf 'x\ny\n' > data
mkdir dir

# Inner script is $2. Optional leading "gawk;" selects that dialect.
# Redirections belong in the script (a closed stdin must be awk's).
run() {
  out=$("$bash" --noprofile --norc -c 'PATH=; cd "$1" || exit 1; eval "$2"' _ "$d" "$1" 2>"$d/err")
  rc=$?
  err=$(cat "$d/err")
}
check() {
  local label=$1 rc_want=$2 out_want=$3 err_want=$4 script=$5
  run "$script"
  if [[ $rc == "$rc_want" && "$out" == "$out_want" && "$err" == "$err_want" ]]; then
    ok "$label"
  else
    no "$label rc=$rc want=$rc_want"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n    want-err [%s]\n' "$out" "$out_want" "$err" "$err_want"
  fi
}

# A read of this file fails at once on this kernel (EIO). Skip the cases
# that need that if a byte can be read, so a readable mem does not fail them.
mem_fails=0
python3 - <<'PY'
import os, sys
fd = os.open("/proc/self/mem", os.O_RDONLY)
try:
    os.read(fd, 1)
except OSError:
    sys.exit(0)
sys.exit(1)
PY
mem_fails=$?

check 'control: a normal file is read' 0 $'x\ny' '' 'awk 1 data'
check 'control: getline on a missing file is -1' 0 '-1' '' 'awk '\''BEGIN{print (getline l < "nosuch")}'\'''
check 'closed stdin is a read error, status 2' 2 '' 'awk: read error (Bad file descriptor)' 'awk 1 <&-'
check 'END does not run after a read error' 2 '' 'awk: read error (Bad file descriptor)' 'awk '\''END{print NR}'\'' <&-'
check 'getline on a directory is -1 and the script continues' 0 $'-1\nafter ' '' 'awk '\''BEGIN{print (getline l < "dir"); print "after", l}'\'''
check 'a second getline on that directory is still -1' 0 $'-1\n-1' '' 'awk '\''BEGIN{print (getline a < "dir"); print (getline b < "dir")}'\'''
check 'output before the error is kept, END is skipped' 2 'hi' 'awk: read error (Bad file descriptor)' 'awk '\''BEGIN{print "hi"} END{print "E"}'\'' <&-'
check 'gawk dialect names the input file' 2 '' 'awk: fatal: error reading input file `-'"'"': Bad file descriptor' 'BASHOS_AWK_DIALECT=gawk awk 1 <&-'
check 'gawk dialect adds the source line after a statement has run' 2 'hi' 'awk: cmd. line:1: fatal: error reading input file `-'"'"': Bad file descriptor' 'BASHOS_AWK_DIALECT=gawk awk '\''BEGIN{print "hi"} 1'\'' <&-'
check 'getline at end of file is 0' 0 $'1\n1\n0' '' 'awk '\''BEGIN{print (getline a < "data"); print (getline b < "data"); print (getline c < "data")}'\'''
check 'getline on the main input returns -1 and END still runs' 0 $'-1\nE' '' 'awk '\''BEGIN{print (getline)} END{print "E"}'\'' <&-'

if [[ $mem_fails == 0 ]]; then
  check 'a named file that cannot be read is status 2 and skips END' 2 $'x\ny' 'awk: read error (Input/output error)' 'awk '\''{print} END{print "E", NR}'\'' data /proc/self/mem'
  check 'the next getline moves on after a read error' 0 $'-1\n1' '' 'awk '\''BEGIN{print (getline); print (getline)}'\'' /proc/self/mem data'
  check 'gawk dialect names that file after a record has been read' 2 $'x\ny' 'awk: cmd. line:1: fatal: error reading input file `/proc/self/mem'"'"': Input/output error' 'BASHOS_AWK_DIALECT=gawk awk '\''{print} END{print "E"}'\'' data /proc/self/mem'
  check 'getline on a file that cannot be read is -1, not fatal' 0 $'-1\nafter' '' 'awk '\''BEGIN{print (getline l < "/proc/self/mem"); print "after"}'\'''
  check 'paragraph mode does not treat a read error as end of file' 2 '' 'awk: read error (Input/output error)' 'awk '\''BEGIN{RS=""} END{print "E", NR}'\'' /proc/self/mem'
  check 'a regular-expression RS does not treat a read error as end of file' 2 '' 'awk: read error (Input/output error)' 'awk '\''BEGIN{RS=".+" } END{print "E"}'\'' /proc/self/mem'
else
  echo '  SKIP  /proc/self/mem can be read; named-file read-error cases not run'
fi

echo "r88-a3-003: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
