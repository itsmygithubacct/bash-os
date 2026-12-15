#!/bin/bash
# r78-a3-008: lz4 --list prints lz4 1.10's frame table on stdout: a summary
# line per file, or with -v one line per frame. Fixed expectations always;
# byte comparison against lz4(1) when the host has version 1.10.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r78-a3-008.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
L() { "$bash" --noprofile --norc -c 'lz4 "$@"' _ "$@"; }

if [[ $("$bash" --noprofile --norc -c 'type -t lz4' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no lz4 builtin'; exit 0
fi
cd "$d" || exit 1
seq 100 > f
L -q f f.lz4
L -q --content-size f c.lz4
L -q -l f l.lz4
cat f.lz4 c.lz4 > fc.lz4
cat l.lz4 f.lz4 > lf.lz4
printf '\x50\x2a\x4d\x18\x03\x00\x00\x00abc' > sk.bin
cat sk.bin f.lz4 > skf.lz4
seq 300000 > big; L -q -B5 big big.lz4
: > empty.lz4
cat f.lz4 > trail.lz4; printf 'XYZW' >> trail.lz4
mkdir dir

head='    Frames           Type Block  Compressed  Uncompressed    Ratio   Filename'
out=$(L --list f.lz4 2>&1); rc=$?
want="$head
         1       LZ4Frame   B4I      311.00             -        -   f.lz4"
[[ $rc == 0 && $out == "$want" ]] && ok "--list one frame" || no "--list one frame: rc=$rc [$out]"

out=$(L --list c.lz4 2>&1)
[[ $out == *'         1       LZ4Frame   B4I      319.00        292.00   109.25%  c.lz4 ' ]] \
  && ok "--list with a recorded content size" || no "--list content size: [$out]"

out=$(L --list "$d/fc.lz4" 2>&1)
[[ $out == *'         2       LZ4Frame   B4I      630.00             -        -   fc.lz4' ]] \
  && ok "--list two frames, base name only" || no "--list two frames: [$out]"

out=$(L --list lf.lz4 skf.lz4 sk.bin l.lz4 2>&1)
want="$head
         2              -     -      614.00             -        -   lf.lz4
         2              -     -      322.00             -        -   skf.lz4
         1 SkippableFrame     -       11.00             -        -   sk.bin
         1    LegacyFrame     -      303.00             -        -   l.lz4"
[[ $out == "$want" ]] && ok "--list legacy, skippable and mixed frames" || no "--list mixed: [$out]"

out=$(L --list big.lz4 2>&1)
[[ $out == *'   B5I       1.18M             -        -   big.lz4' ]] && ok "--list size units" || no "--list units: [$out]"

out=$(L -v --list fc.lz4 2>/dev/null)
sp=' '   # lz4 ends a frame row that has no content size with a space
want="fc.lz4(1/1)
     Frame           Type Block Checksum           Compressed         Uncompressed     Ratio
         1       LZ4Frame   B4I    XXH32                  311                    -         -$sp
         2       LZ4Frame   B4I    XXH32                  319                  292    109.25%"
[[ $out == *"$want"* ]] && ok "-v --list frame rows" || no "-v --list: [$out]"

for bad in empty.lz4 trail.lz4 f; do
  err=$(L --list "$bad" 2>&1 >/dev/null); rc=$?
  [[ $rc == 1 && $err == "lz4: $bad: File format not recognized " ]] \
    && ok "--list $bad not recognized" || no "--list $bad: rc=$rc [$err]"
done
for bad in missing dir; do
  err=$(L --list "$bad" f.lz4 2>&1 >/dev/null); rc=$?
  [[ $rc == 1 && $err == "lz4: $bad is not a regular file " ]] \
    && ok "--list $bad is not a regular file" || no "--list $bad: rc=$rc [$err]"
done

out=$(L --list < f.lz4 2>&1); rc=$?
[[ $rc == 0 && $out == "$head" ]] && ok "--list with no FILE prints only the heading" || no "--list stdin: rc=$rc [$out]"

# Other modes are unchanged.
L -t f.lz4 2>/dev/null && ok "-t still works" || no "-t failed"

if command -v lz4 >/dev/null && [[ $(lz4 -V 2>&1) == *v1.10.* ]]; then
  for args in "--list f.lz4 c.lz4 fc.lz4 lf.lz4 skf.lz4 sk.bin l.lz4 big.lz4" \
              "-v --list fc.lz4 lf.lz4 skf.lz4" "--list trail.lz4" "-v --list trail.lz4" \
              "--list f.lz4 missing c.lz4" "-q --list f.lz4" "-m --list f.lz4" "--list empty.lz4"; do
    # shellcheck disable=SC2086
    g=$(lz4 $args 2>&1 >/dev/null; echo "rc=$?"; lz4 $args 2>/dev/null)
    # shellcheck disable=SC2086
    b=$(L $args 2>&1 >/dev/null; echo "rc=$?"; L $args 2>/dev/null)
    g=$(grep -v '^\*\*\* lz4 v' <<<"$g"); b=$(grep -v '^\*\*\* lz4 v' <<<"$b")
    [[ $g == "$b" ]] && ok "matches lz4(1): lz4 $args" || no "lz4 $args: gnu [$g] builtin [$b]"
  done
fi

echo "r78-a3-008: $pass passed, $fail failed"
(( fail == 0 ))
