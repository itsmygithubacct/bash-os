#!/bin/bash
# r99-a3-002: split stopped with "output file suffixes exhausted" after 676
# pieces (100 with -d). As GNU split, without -a, -n or a start value the
# suffix now widens instead (xyz, xzaaa ...; x89, x9000 ...), and -n sizes
# the suffix for its N pieces (or rejects an -a that is too short).
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a3-002.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t split) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no split builtin'; exit 0
fi
cd "$d" || exit 1
for ((i = 1; i <= 1000; i++)); do echo "$i"; done > in
# check LABEL WANT ARGS...: WANT is "rc|pieces|first|last|stderr"
check() {
  local label=$1 want=$2 got rc names; shift 2
  rm -rf w; mkdir w
  (cd w && "$bash" --noprofile --norc -c 'PATH=; split "$@"' sh "$@" 2> ../e); rc=$?
  names=(w/*); names=("${names[@]#w/}")
  [[ ${names[0]} == '*' ]] && names=('')
  local n=${#names[@]}; [[ ${names[0]} ]] || n=0
  got="$rc|$n|${names[0]}|${names[-1]}|$(< e)"
  if [[ $got == "$want" ]]; then ok "$label"; else no "$label: got '$got'"; fi
}
head -n 700 in > in700
check 'split -l 1, 700 lines' '0|700|xaa|xzabx|' -l 1 ../in700
check 'split -d -l 1, 700 lines' '0|700|x00|x9609|' -d -l 1 ../in700
head -n 300 in > in300
check 'split -x -l 1, 300 lines' '0|300|x00|xf03b|' -x -l 1 ../in300
check 'split -a 0 is the default' '0|700|xaa|xzabx|' -a 0 -l 1 ../in700
check 'split -d -l 1 --additional-suffix' '0|1000|x00.t|x990009.t|' -d -l 1 --additional-suffix=.t ../in
check 'explicit -a 2 still runs out' "1|676|xaa|xzz|split: output file suffixes exhausted" -a 2 -l 1 ../in700
check 'a start value keeps the width' "1|100|x00|x99|split: output file suffixes exhausted" --numeric-suffixes=0 -l 1 ../in700
check '-n r/700 sizes the suffix' '0|700|xaaa|xbax|' -n r/700 ../in700
check '-n with start value' '0|30|x05|x34|' -n 30 --numeric-suffixes=5 ../in700
check '-n with -a too short' '1|0|||split: the suffix length needs to be at least 2' -n 30 -a 1 ../in700
# -n N with a start value: as GNU set_suffix_length, FROM is read as
# decimal for the length, even with --hex-suffixes (review finding S1).
check '-n 245 --hex-suffixes=10 runs out at xff' "1|240|x10|xff|split: output file suffixes exhausted" -n 245 --hex-suffixes=10 ../in
check '-n 200 --hex-suffixes=100 fits in 3' '0|200|x100|x1c7|' -n 200 --hex-suffixes=100 ../in
check '-n 300 -a 2 --hex-suffixes=99 is too short' '1|0|||split: the suffix length needs to be at least 3' -n 300 -a 2 --hex-suffixes=99 ../in
check '-n l/245 --hex-suffixes=10' "1|240|x10|xff|split: output file suffixes exhausted" -n l/245 --hex-suffixes=10 ../in
check '-n 95 --numeric-suffixes=10' '0|95|x010|x104|' -n 95 --numeric-suffixes=10 ../in
check 'upper-case hex start is invalid' "1|0|||split: 'A': invalid start value for hexadecimal suffix
Try 'split --help' for more information." -n 16 --hex-suffixes=A ../in
rm -rf w; mkdir w
(cd w && "$bash" --noprofile --norc -c 'PATH=; split -l 1 ../in700')
cat w/x* | cmp -s - in700 && ok 'pieces concatenate back to the input' || no 'pieces differ from the input'
echo "r99-a3-002: $pass passed, $fail failed"
(( fail == 0 ))
