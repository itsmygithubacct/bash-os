#!/bin/bash
# r99-a6-015: zstd prints its completion summary on stderr, as zstd 1.5.7
# does at its default display level, whether or not stderr is a terminal:
#   "f                    :161.90%   (    21 B =>     34 B, f.zst) "
#   "f.zst               : 21 bytes "
# for one input, and one total line for several. -q drops it; output to
# standard output (-c, a pipe) prints it only with -v, which also prints
# the banner. The builtin printed nothing.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a6-015.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' zstd "$@"; }
seq 10 > f; seq 10 > g; : > e
if ! Z -q -c f > /dev/null 2>err; then echo "SKIP: $(head -1 err)"; exit 0; fi
t() {   # NAME PATTERN ARGS...  -> stderr (with "rc=N") matches the extended regex
  local n=$1 re=$2 got; shift 2
  got=$(Z "$@" < f 2>&1 >/dev/null; echo "rc=$?")
  [[ $got =~ ^${re}$ ]] && ok "$n" || no "$n: [$got]"
}
banner='\*\*\* Zstandard CLI \(64-bit\) v[0-9.]+, by [^*]+\*\*\*'
c1='f                    :[ 0-9]{3}\.[0-9]{2}%   \(    21 B => +[0-9]+ B, '
t 'compress: one line' "${c1}f\.zst\) "$'\n''rc=0' -f f
t '-q: no summary' 'rc=0' -q -f f
t '-c: no summary' 'rc=0' -c f
t '-cv: banner and summary to /*stdout*\' "${banner}"$'\n'"${c1}/\*stdout\*\\\\\) "$'\n''rc=0' -cv f
t '-qv: summary, no banner' "${c1}f\.zst\) "$'\n''rc=0' -qv -f f
t '-o: the named output' "${c1}x\.zst\) "$'\n''rc=0' -o x.zst f
t 'stdin to -o: /*stdin*\' '/\*stdin\*\\            :[ 0-9]{3}\.[0-9]{2}%   \(    21 B => +[0-9]+ B, y\.zst\) '$'\n''rc=0' -o y.zst
t 'pipe to pipe: no summary' 'rc=0'
t 'empty input: no ratio' 'e                    :  \(     0 B => +[0-9]+ B, e\.zst\) '$'\n''rc=0' -f e
t 'several: one total' '  2 files compressed : [0-9.]+% \(    42   B => +[0-9]+   B\)'$'\n''rc=0' -f f g
t 'several with -v: each, then the total' "${banner}"$'\n'"${c1}f\.zst\) "$'\n''g                    :[ 0-9.]{6}%   \(    21 B => +[0-9]+ B, g\.zst\) '$'\n''  2 files compressed : [0-9.]+% \(    42   B => +[0-9]+   B\)'$'\n''rc=0' -v -f f g
t 'decompress: bytes' 'f\.zst               : 21 bytes '$'\n''rc=0' -d -f f.zst
t 'test: bytes' 'f\.zst               : 21 bytes '$'\n''rc=0' -t f.zst
t 'decompress several: one total' '2 files decompressed :     42 bytes total '$'\n''rc=0' -d -f f.zst g.zst
t '-dc: no summary' 'rc=0' -dc f.zst
t 'a failed input is not counted' "zstd: can't stat nosuch : No such file or directory -- ignored "$'\n''  1 files compressed : [0-9.]+% \(    21   B => +[0-9]+   B\)'$'\n''rc=1' -f nosuch f
mkdir -p r/s; seq 3 > r/a; seq 4 > r/s/b
t '-r: the files below count' '  2 files compressed : [0-9.]+% \(    14   B => +[0-9]+   B\)'$'\n''rc=0' -r -f r
echo "r99-a6-015: $pass passed, $fail failed"
exit $(( fail > 0 ))
