#!/usr/bin/env bash
# r87-a3-001: sort accepts the obsolete origin-zero key "+POS1 [-POS2]".
# +1 -2 is -k2,2. The form is on unless _POSIX2_VERSION is 200112..200808,
# where it needs a following -POS2 and POSIXLY_CORRECT unset.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
unset POSIXLY_CORRECT _POSIX2_VERSION
d=$(mktemp -d /tmp/r87-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t sort) == builtin ]]'; then
  echo 'SKIP: no sort builtin'; exit 0
fi

# S args... runs the builtin sort in $d. Status is the sort status.
S() {
  "$bash" --noprofile --norc -c 'PATH=; cd "$1" || exit 1; shift; sort "$@"' _ "$d" "$@"
}

cd "$d" || exit 1
printf 'b 1 z\na 2 y\nc 0 x\n' > k
printf 'b a m\na a z\n' > tie
printf 'B a\na B\n' > fold
printf 'a 10 z\nb 2 y\nc 2 x\n' > nums
printf 'a:xy:z\nb:x:q\n' > col
printf 'm:a:z\nm:aa:\nq:b:c\n' > words
printf '  b  2\na\t10\n' > blanks
printf 'Jan x\nFeb x\nDec x\nxxx x\n' > mon

# expect LABEL RC STDOUT -- command...
expect() {
  local label=$1 rc_want=$2 out_want=$3
  shift 3
  local out rc
  out=$(S "$@" 2>"$d/err"); rc=$?
  if [[ $rc == "$rc_want" && "$out" == "$out_want" ]]; then
    ok "$label"
  else
    no "$label rc=$rc want=$rc_want"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$out_want" "$(cat "$d/err")"
  fi
}
cba=$'c 0 x\nb 1 z\na 2 y'
abc=$'a 2 y\nb 1 z\nc 0 x'
bac=$'b 1 z\na 2 y\nc 0 x'

expect 'control -k2,2' 0 "$cba" -k2,2 k
expect '+1 -2 is field 2' 0 "$cba" +1 -2 k
expect '-r +2 -3 is field 3 reversed' 0 "$bac" -r +2 -3 k
expect '-n +1.0 -2 is field 2 numeric' 0 "$cba" -n +1.0 -2 k
expect '+1 to end of line' 0 "$cba" +1 k
expect '+1 -2 equal keys use the whole line' 0 $'a a z\nb a m' +1 -2 tie
expect '+1 alone keeps the rest of the line' 0 $'b a m\na a z' +1 tie
expect '-s +1 -2 keeps input order' 0 $'b a m\na a z' -s +1 -2 tie
expect '+0 -1 is field 1' 0 "$abc" +0 -1 k
expect '++1 -2 skips one field' 0 "$cba" ++1 -2 k
expect '+ 1 -2 allows a blank' 0 "$cba" '+ 1' -2 k
expect '+01 -02' 0 "$cba" +01 -02 k
expect 'key after the file name' 0 "$cba" k +1 -2
expect '-k then +POS keeps that order' 0 "$abc" -k1,1 +1 -2 k
expect '+POS then -k keeps that order' 0 "$cba" +1 -2 -k1,1 k
expect 'two obsolete keys' 0 "$abc" +0 -1 +2 -3 k
expect 'letters on the key are numeric' 0 "$cba" +1n -2 k
expect 'global -n is not inherited over r' 0 "$abc" -n +1r -2 k
expect 'fold on the obsolete key' 0 $'a B\nB a' +0f -1 fold
expect 'global -f is inherited' 0 $'a B\nB a' -f +0 -1 fold
expect '-t and a character offset' 0 $'b:x:q\na:xy:z' -t: +1.1 -2 col
expect '-t field 2' 0 $'m:a:z\nm:aa:\nq:b:c' -t: +1 -2 words
expect 'numeric field with a tie' 0 $'b 2 y\nc 2 x\na 10 z' -n +1 -2 nums
expect 'numeric reverse' 0 $'a 10 z\nc 2 x\nb 2 y' -nr +1.0 -2 nums
expect 'month key' 0 $'xxx x\nJan x\nFeb x\nDec x' +0M -1 mon

out=$(POSIXLY_CORRECT=1 S +1 -2 k 2>"$d/err"); rc=$?
[[ $rc == 0 && "$out" == "$cba" ]] && ok 'POSIXLY_CORRECT=1 sort +1 -2' \
  || no "POSIXLY_CORRECT rc=$rc out=[$out] err=$(cat "$d/err")"

out=$(_POSIX2_VERSION=200112 S +1 -2 k 2>"$d/err"); rc=$?
[[ $rc == 0 && "$out" == "$cba" ]] && ok '_POSIX2_VERSION=200112 still accepts +1 -2' \
  || no "200112 +1 -2 rc=$rc out=[$out]"

out=$(_POSIX2_VERSION=200112 S +1 k 2>"$d/err"); rc=$?
[[ $rc == 2 && "$(cat "$d/err")" == *"cannot read: +1:"* ]] \
  && ok '200112 without -POS2 treats +1 as a file' \
  || no "200112 +1 rc=$rc err=$(cat "$d/err")"

out=$(_POSIX2_VERSION=200112 POSIXLY_CORRECT=1 S +1 -2 k 2>"$d/err"); rc=$?
[[ $rc == 2 && "$(cat "$d/err")" == *"cannot read: +1:"* ]] \
  && ok '200112 and POSIXLY_CORRECT leave +1 -2 as files' \
  || no "200112 posixly rc=$rc err=$(cat "$d/err")"

out=$(S -- +1 -2 k 2>"$d/err"); rc=$?
[[ $rc == 2 && "$(cat "$d/err")" == *"cannot read: +1:"* ]] \
  && ok '-- keeps +1 as a file name' \
  || no "-- +1 rc=$rc err=$(cat "$d/err")"

has() { case "$1" in *"$2"*) return 0 ;; *) return 1 ;; esac; }
out=$(S +1 -2x k 2>"$d/err"); rc=$?
err=$(cat "$d/err")
[[ $rc == 2 ]] && has "$err" "stray character in field spec: invalid field specification '-2x'" \
  && ok 'bad -POS2 is a field-spec error' \
  || no "+1 -2x rc=$rc err=$err"

out=$(S +1 -2. k 2>"$d/err"); rc=$?
err=$(cat "$d/err")
[[ $rc == 2 ]] && has "$err" "invalid number after '.': invalid count at start of ''" \
  && ok 'missing character count after -POS2' \
  || no "+1 -2. rc=$rc err=$err"

out=$(S +1x -2 k 2>"$d/err"); rc=$?
err=$(cat "$d/err")
[[ $rc == 2 ]] && has "$err" "invalid option" \
  && ok 'invalid +POS1 is a file, so -2 is an option' \
  || no "+1x rc=$rc err=$err"

out=$(S +1 k -2 2>"$d/err"); rc=$?
err=$(cat "$d/err")
[[ $rc == 2 ]] && has "$err" "invalid option" \
  && ok '-POS2 must follow +POS1' \
  || no "+1 file -2 rc=$rc err=$err"

out=$(S --debug +1 -2 k 2>"$d/err"); rc=$?
err=$(cat "$d/err")
[[ $rc == 0 ]] && has "$out" "c 0 x" && has "$err" "obsolescent key '+1 -2' used; consider '-k 2,2' instead" \
  && ok '--debug names +1 -2 as -k 2,2' \
  || no "--debug rc=$rc err=$err"

out=$(S --debug +2 k 2>"$d/err"); rc=$?
err=$(cat "$d/err")
[[ $rc == 0 ]] && has "$err" "obsolescent key '+2' used; consider '-k 3' instead" \
  && ok '--debug names +2 as -k 3' \
  || no "--debug +2 err=$err"

out=$(S --debug +1.5 -2.3 k 2>"$d/err"); rc=$?
err=$(cat "$d/err")
[[ $rc == 0 ]] && has "$err" "obsolescent key '+1 -3' used; consider '-k 2,3' instead" \
  && ok '--debug drops character offsets from the hint' \
  || no "--debug +1.5 -2.3 err=$err"

# stdin
out=$(S +1 -2 < k 2>"$d/err"); rc=$?
[[ $rc == 0 && "$out" == "$cba" ]] && ok 'stdin +1 -2' || no "stdin rc=$rc out=[$out]"

S +1 -2 -o outk k 2>"$d/err"; rc=$?
[[ $rc == 0 && "$(cat outk)" == "$cba" ]] && ok '-o with an obsolete key' \
  || no "-o rc=$rc out=[$(cat outk 2>/dev/null)]"

if [[ -x /usr/bin/sort ]] && /usr/bin/sort --version 2>/dev/null | grep -q coreutils; then
  # GNU sort names itself from argv[0] (/usr/bin/sort). The builtin says sort.
  norm_err() { sed -e 's|^/usr/bin/sort:|sort:|' -e "s|'/usr/bin/sort --help'|'sort --help'|" "$1"; }
  cmp_gnu() {
    local label=$1; shift
    LC_ALL=C /usr/bin/sort "$@" >"$d/go" 2>"$d/ge"; echo $? >"$d/gr"
    S "$@" >"$d/bo" 2>"$d/be"; echo $? >"$d/br"
    local gr br
    gr=$(cat "$d/gr"); br=$(cat "$d/br")
    norm_err "$d/ge" >"$d/ge.n"
    norm_err "$d/be" >"$d/be.n"
    if cmp -s "$d/go" "$d/bo" && cmp -s "$d/ge.n" "$d/be.n" && [[ $gr == "$br" ]]; then
      ok "gnu $label"
    else
      no "gnu $label (gnu rc=$gr builtin rc=$br)"
      diff -u "$d/go" "$d/bo" | head -12 | sed 's/^/    /'
      diff -u "$d/ge.n" "$d/be.n" | head -12 | sed 's/^/    /'
    fi
  }
  cmp_gnu 'repro +1 -2' +1 -2 k
  cmp_gnu 'repro -r +2 -3' -r +2 -3 k
  cmp_gnu 'repro -n +1.0 -2' -n +1.0 -2 k
  cmp_gnu '+1' +1 k
  cmp_gnu 'tie bounded' +1 -2 tie
  cmp_gnu 'tie open' +1 tie
  cmp_gnu 'stable' -s +1 -2 tie
  cmp_gnu '+0 -1' +0 -1 k
  cmp_gnu '+1.1 -2' +1.1 -2 k
  cmp_gnu '+1 -2.1' +1 -2.1 k
  cmp_gnu '+1 -2.0' +1 -2.0 k
  cmp_gnu '+1 -0' +1 -0 k
  cmp_gnu '+2 -1' +2 -1 k
  cmp_gnu 'blanks b' +1b -2 blanks
  cmp_gnu 'global b' -b +1 -2 blanks
  cmp_gnu 'month global' -M +0 -1 mon
  cmp_gnu 'r not on n key' -r +1n -2 k
  cmp_gnu 'check' -c +1 -2 k
  cmp_gnu 'debug +1 -2' --debug +1 -2 k
  cmp_gnu 'debug +0' --debug +0 k
  cmp_gnu 'debug +1.5 -2.0' --debug +1.5 -2.0 k
  cmp_gnu 'stray end' +1 -2x k
  cmp_gnu 'dot end' +1 -2. k
  cmp_gnu 'dot x' +1 -2.x k
  cmp_gnu 'not a key' +1x -2 k
  ( cd "$d" && _POSIX2_VERSION=200112 LC_ALL=C /usr/bin/sort +1 -2 +3 k >go 2>ge; echo $? >gr )
  ( _POSIX2_VERSION=200112 S +1 -2 +3 k >"$d/bo" 2>"$d/be"; echo $? >"$d/br" )
  if cmp -s "$d/go" "$d/bo" && cmp -s "$d/ge" "$d/be" && [[ $(cat "$d/gr") == $(cat "$d/br") ]]; then
    ok 'gnu 200112 sticky +3'
  else
    no 'gnu 200112 sticky +3'
    diff -u "$d/ge" "$d/be" | head -12 | sed 's/^/    /'
  fi
fi

echo "r87-a3-001: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
