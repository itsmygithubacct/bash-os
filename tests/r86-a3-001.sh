#!/bin/bash
# r86-a3-001: zstd -V/--version is accepted together with other options.
# -qV prints only the version number; -vV adds the formats line; -V exits
# at once, so a later operand or a bad option is not read.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r86-a3-001.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' _ "$@"; }

if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1

banner='*** Zstandard CLI (64-bit) v1.5.7, by Yann Collet ***'
supports='*** supports: zstd, zstd legacy v0.5+, gzip, lz4, lzma, xz '
bare='1.5.7'

ver() {  # NAME WANT ARGS...
  local n=$1 want=$2 rc o
  shift 2
  o=$(Z "$@" </dev/null 2>err); rc=$?
  [[ $rc == 0 && $o == "$want" && ! -s err ]] && ok "$n" || no "$n: rc=$rc out=[$o] err=[$(cat err)]"
}

ver 'zstd -V' "$banner" -V
ver 'zstd -qV' "$bare" -qV
ver 'zstd -q -V' "$bare" -q -V
ver 'zstd -q --version' "$bare" -q --version
ver 'zstd --quiet --version' "$bare" --quiet --version
o=$(Z -vV </dev/null 2>err); rc=$?
[[ $rc == 0 && $o == "$banner"$'\n'"$supports" && ! -s err ]] && ok "zstd -vV text" || no "zstd -vV text: rc=$rc out=[$o] err=[$(cat err)]"
o=$(Z --verbose --version </dev/null 2>err); rc=$?
[[ $rc == 0 && $o == "$banner"$'\n'"$supports" && ! -s err ]] && ok "zstd --verbose --version" || no "--verbose --version: rc=$rc out=[$o]"

# Quiet and verbose cancel back to the banner. -V exits before a following -q.
o=$(Z -qvV </dev/null 2>err); rc=$?
[[ $rc == 0 && $o == "$banner" && ! -s err ]] && ok "zstd -qvV is the banner" || no "-qvV: rc=$rc out=[$o]"
o=$(Z -Vq </dev/null 2>err); rc=$?
[[ $rc == 0 && $o == "$banner" && ! -s err ]] && ok "zstd -Vq ignores the later q" || no "-Vq: rc=$rc out=[$o]"

# An operand or a bad option after -V is not read. A bad option before it still fails.
o=$(Z -V missing-operand </dev/null 2>err); rc=$?
[[ $rc == 0 && $o == "$banner" && ! -s err ]] && ok "zstd -V ignores a following operand" || no "-V operand: rc=$rc out=[$o] err=[$(cat err)]"
o=$(Z -V --bogus </dev/null 2>err); rc=$?
[[ $rc == 0 && $o == "$banner" && ! -s err ]] && ok "zstd -V ignores a following bad option" || no "-V --bogus: rc=$rc err=[$(cat err)]"
o=$(Z --bogus -V </dev/null 2>err); rc=$?
[[ $rc != 0 && -z $o ]] && ok "a bad option before -V still fails" || no "--bogus -V: rc=$rc out=[$o]"

# -qV must not compress standard input.
printf 'hello\n' > in
o=$(Z -qV <in 2>err); rc=$?
[[ $rc == 0 && $o == "$bare" && ! -s err ]] && ok "zstd -qV does not read standard input" || no "-qV stdin: rc=$rc out=[$o] err=[$(cat err)]"

echo "r86-a3-001: $pass passed, $fail failed"
(( fail == 0 ))
