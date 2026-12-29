#!/usr/bin/env bash
# tests/file-magic-env.sh [BINARY]
# r75-c1-004: MAGIC names the database when -m is omitted.
# A prefix assignment, an exported variable, and the process environment
# all select it. An unexported shell variable does not. An explicit -m
# still names its own file. file -l on that database exits 0 and starts
# with "Set 0:".
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-magic-env: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-magic-env: SKIP (file is not a builtin)"; exit 0; }

work=$(mktemp -d "$HERE/build/.file-magic-env.XXXXXX")
trap 'rm -rf "$work"' EXIT
umask 077
printf '0 string R75BOX Daylog record\n!:mime application/x-daylog\n' > "$work/project.magic"
printf '0 string R75OTHER Other record\n!:mime application/x-other\n' > "$work/other.magic"
printf 'R75BOX record\n' > "$work/sample"
export LC_ALL=C

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

# Modes: prefix, export, process, unset, plain (unexported assignment).
run() {
  local tag=$1 mode=$2 mag=$3
  shift 3
  local out=$work/out-$tag err=$work/err-$tag rc=0
  case $mode in
    prefix)
      "$BX" --noprofile --norc -c 'cd "$1" && PATH= && MAGIC="$2" file "${@:3}"' \
        bash "$work" "$mag" "$@" >"$out" 2>"$err" || rc=$?
      ;;
    export)
      "$BX" --noprofile --norc -c 'cd "$1" && PATH= && export MAGIC="$2" && file "${@:3}"' \
        bash "$work" "$mag" "$@" >"$out" 2>"$err" || rc=$?
      ;;
    process)
      env -u MAGIC MAGIC="$mag" LC_ALL=C "$BX" --noprofile --norc \
        -c 'cd "$1" && PATH= && file "${@:2}"' bash "$work" "$@" >"$out" 2>"$err" || rc=$?
      ;;
    unset)
      env -u MAGIC LC_ALL=C "$BX" --noprofile --norc \
        -c 'cd "$1" && PATH= && unset MAGIC && file "${@:2}"' bash "$work" "$@" >"$out" 2>"$err" || rc=$?
      ;;
    plain)
      "$BX" --noprofile --norc -c 'cd "$1" && PATH= && MAGIC="$2" && file "${@:3}"' \
        bash "$work" "$mag" "$@" >"$out" 2>"$err" || rc=$?
      ;;
    *)
      echo "file-magic-env: bad mode $mode" >&2
      exit 2
      ;;
  esac
  printf '%s\n' "$rc" > "$work/rc-$tag"
}

expect_out() {
  local tag=$1 want=$2
  local got rc
  got=$(cat "$work/out-$tag")
  rc=$(cat "$work/rc-$tag")
  if [[ $rc == 0 && $got == "$want" && ! -s $work/err-$tag ]]; then
    ok "$tag"
  else
    no "$tag: rc=$rc got=$(printf '%s' "$got" | tr '\n' ' ') err=$(tr '\n' ' ' < "$work/err-$tag")"
  fi
}

proj=$work/project.magic
other=$work/other.magic

run explicit-desc unset - -b -m project.magic sample
expect_out explicit-desc "Daylog record"
run explicit-mime unset - -b --mime-type -m project.magic sample
expect_out explicit-mime "application/x-daylog"

run plain-desc unset - -b sample
expect_out plain-desc "ASCII text"
run plain-mime unset - -b --mime-type sample
expect_out plain-mime "text/plain"

for mode in prefix export process; do
  run "$mode-desc" "$mode" "$proj" -b sample
  expect_out "$mode-desc" "Daylog record"
  run "$mode-mime" "$mode" "$proj" -b --mime-type sample
  expect_out "$mode-mime" "application/x-daylog"
done

run relative prefix project.magic -b sample
expect_out relative "Daylog record"

run unexported plain "$proj" -b sample
expect_out unexported "ASCII text"

printf '%s\n' sample > "$work/names"
run prefix-batch-desc prefix "$proj" -b -f names
expect_out prefix-batch-desc "Daylog record"
run prefix-batch-mime prefix "$proj" -b --mime-type -f names
expect_out prefix-batch-mime "application/x-daylog"
run prefix-from prefix "$proj" -b --mime-type --files-from=names
expect_out prefix-from "application/x-daylog"
run plain-batch unset - -b -f names
expect_out plain-batch "ASCII text"
run explicit-batch unset - -b --mime-type -m project.magic -f names
expect_out explicit-batch "application/x-daylog"

run override prefix "$other" -b -m project.magic sample
expect_out override "Daylog record"
run explicit-other prefix "$proj" -b -m other.magic sample
expect_out explicit-other "ASCII text"

run missing prefix "$work/missing.magic" -b sample
mrc=$(cat "$work/rc-missing")
mgot=$(cat "$work/out-missing")
if [[ $mrc != 0 && -z $mgot ]]; then
  ok "missing MAGIC fails"
else
  no "missing MAGIC: rc=$mrc got=$(printf '%s' "$mgot" | tr '\n' ' ')"
fi

run empty prefix "" -b sample
erc=$(cat "$work/rc-empty")
egot=$(cat "$work/out-empty")
if [[ $erc != 0 && -z $egot ]]; then
  ok "empty MAGIC fails"
else
  no "empty MAGIC: rc=$erc got=$(printf '%s' "$egot" | tr '\n' ' ')"
fi

list_rc=0
"$BX" --noprofile --norc -c 'cd "$1" && PATH= && MAGIC=$2 file -l > list' \
  bash "$work" "$proj" >"$work/out-list" 2>"$work/err-list" || list_rc=$?
first=$(IFS= read -r line < "$work/list" && printf '%s' "$line")
bytes=$(stat -c %s "$work/list")
if [[ $list_rc == 0 && $first == "Set 0:" && $bytes -lt 8000 ]] \
   && grep -q 'Daylog record' "$work/list" \
   && [[ $(<"$work/err-list") == "unknown, 0: Warning: using regular magic file \`$proj'" ]]; then
  ok "file -l ($bytes bytes)"
else
  no "file -l rc=$list_rc first=$first bytes=$bytes err=$(tr '\n' ' ' < "$work/err-list")"
fi

echo "file-magic-env: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
