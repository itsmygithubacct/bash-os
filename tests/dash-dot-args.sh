#!/usr/bin/env bash
# tests/dash-dot-args.sh [BINARY]
# r74-c2-002. As sh or dash, `.' ignores operands after the filename and
# leaves the caller's positional parameters in place, including inside the
# file. bash and bash --posix still assign those operands for the duration.
# A private directory holds the scripts. Nothing outside it is changed.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { printf 'dash-dot-args: missing %s\n' "$BX" >&2; exit 1; }

d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
mkdir -p "$d/bin" "$d/work"
ln -s "$BX" "$d/bin/sh"
ln -s "$BX" "$d/bin/dash"
ln -s "$BX" "$d/bin/bash"
work=$d/work

cat > "$work/show-args" <<'EOF'
printf 'inside: argc=%s arg1=[%s] arg2=[%s]\n' "$#" "${1-}" "${2-}"
EOF
cat > "$work/with-args" <<'EOF'
set -- caller
. ./show-args "two words" ""
printf 'after: argc=%s arg1=[%s]\n' "$#" "$1"
EOF
cat > "$work/file-only" <<'EOF'
set -- caller
. ./show-args
printf 'after: argc=%s arg1=[%s]\n' "$#" "$1"
EOF
cat > "$work/none" <<'EOF'
. ./show-args "two words" ""
printf 'after: argc=%s arg1=[%s]\n' "$#" "${1-}"
EOF
cat > "$work/shifter" <<'EOF'
shift
printf 'inside: argc=%s arg1=[%s]\n' "$#" "${1-}"
EOF
cat > "$work/with-shift" <<'EOF'
set -- caller extra
. ./shifter "two words" ""
printf 'after: argc=%s arg1=[%s]\n' "$#" "${1-}"
EOF
cat > "$work/file-shift" <<'EOF'
set -- caller extra
. ./shifter
printf 'after: argc=%s arg1=[%s]\n' "$#" "${1-}"
EOF
printf 'false\n' > "$work/fail"
cat > "$work/with-fail" <<'EOF'
set -- caller
. ./fail "two words" ""
printf 'after-status=%s argc=%s arg1=[%s]\n' "$?" "$#" "$1"
EOF

kept=$'inside: argc=1 arg1=[caller] arg2=[]\nafter: argc=1 arg1=[caller]'
passed=$'inside: argc=2 arg1=[two words] arg2=[]\nafter: argc=1 arg1=[caller]'
none_kept=$'inside: argc=0 arg1=[] arg2=[]\nafter: argc=0 arg1=[]'
none_passed=$'inside: argc=2 arg1=[two words] arg2=[]\nafter: argc=0 arg1=[]'
shift_kept=$'inside: argc=1 arg1=[extra]\nafter: argc=1 arg1=[extra]'
shift_temp=$'inside: argc=1 arg1=[]\nafter: argc=2 arg1=[caller]'
fail_line='after-status=1 argc=1 arg1=[caller]'

pass=0
failc=0
check() {
  local name="$1" want="$2" rc
  shift 2
  ( cd "$work" && "$@" >"$d/out" 2>"$d/err" )
  rc=$?
  if [[ $rc == 0 && ! -s $d/err ]] && printf '%s\n' "$want" | cmp -s - "$d/out"; then
    pass=$((pass + 1))
  else
    failc=$((failc + 1))
    printf 'FAIL %s (exit %s)\n' "$name" "$rc"
    printf 'stdout:\n'; cat "$d/out"
    printf 'stderr:\n'; cat "$d/err"
  fi
}

for name in sh dash; do
  check "$name with-args" "$kept" "$d/bin/$name" with-args
  check "$name file-only" "$kept" "$d/bin/$name" file-only
  check "$name none" "$none_kept" "$d/bin/$name" none
  check "$name with-shift" "$shift_kept" "$d/bin/$name" with-shift
  check "$name file-shift" "$shift_kept" "$d/bin/$name" file-shift
  check "$name with-fail" "$fail_line" "$d/bin/$name" with-fail
done
check 'sh -c with-args' "$kept" "$d/bin/sh" -c \
  'set -- caller; . ./show-args "two words" ""; printf "after: argc=%s arg1=[%s]\n" "$#" "$1"'
for flag in '' --posix; do
  label=bash${flag:+ $flag}
  check "$label with-args" "$passed" "$d/bin/bash" $flag with-args
  check "$label file-only" "$kept" "$d/bin/bash" $flag file-only
  check "$label none" "$none_passed" "$d/bin/bash" $flag none
  check "$label with-shift" "$shift_temp" "$d/bin/bash" $flag with-shift
  check "$label file-shift" "$shift_kept" "$d/bin/bash" $flag file-shift
  check "$label with-fail" "$fail_line" "$d/bin/bash" $flag with-fail
done

printf 'dash-dot-args: %s passed, %s failed\n' "$pass" "$failc"
[[ $failc == 0 ]]
