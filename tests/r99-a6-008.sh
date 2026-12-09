#!/bin/bash
# r99-a6-008: -o (or -D) as the last word is zstd's "error: missing command
# argument", status 1, with nothing read or written. The builtin printed
# "-o: option requires an argument" and its usage, with status 2.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-a6-008.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable zstd 2>/dev/null; [[ $(type -t zstd) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no zstd builtin'; exit 0
fi
cd "$d" || exit 1
Z() { "$bash" --noprofile --norc -c 'PATH=; zstd "$@"' zstd "$@"; }
seq 10 > f
for args in '-o' '-q -o' '-qo' '-d -o' '-f -D' '-q -k -D'; do
  # shellcheck disable=SC2086
  Z $args < f > out 2> err; rc=$?
  [[ $rc == 1 && $(cat err) == 'error: missing command argument ' && ! -s out && $(ls -A) == $'err\nf\nout' ]] \
    && ok "zstd $args: missing command argument" || no "zstd $args: rc=$rc err=[$(cat err)] files=[$(ls -A | tr '\n' ' ')]"
done
echo "r99-a6-008: $pass passed, $fail failed"
exit $(( fail > 0 ))
