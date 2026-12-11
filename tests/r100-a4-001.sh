#!/bin/bash
# r100-a4-001: tar --quoting-style=shell-escape keeps a run of control
# bytes in one $'...' and does not add '' after a trailing control byte.
# shell-escape-always uses the same escapes. A name with no special bytes
# stays bare in shell-escape and is quoted in shell-escape-always.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a4-001.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar' >/dev/null 2>&1; then
  echo 'SKIP: no tar builtin'; exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo 'SKIP: no python3 to build the test archive'; exit 0
fi
cd "$d" || exit 1
export LC_ALL=C
python3 - << 'PY'
import io, tarfile
names = ["a\x01\x02b", "end\x01", "\x01start", "mix\x01a\x02", "plain"]
with tarfile.open("a.tar", "w") as t:
    for n in names:
        info = tarfile.TarInfo(n)
        data = b"z\n"
        info.size = len(data)
        info.mtime = 0
        info.mode = 0o644
        t.addfile(info, io.BytesIO(data))
PY
T() { "$bash" --noprofile --norc -c 'enable tar; tar "$@"' tar "$@"; }
want=$(printf '%s\n' \
  "''\$'\\001''start'" \
  "'a'\$'\\001\\002''b'" \
  "'end'\$'\\001'" \
  "'mix'\$'\\001''a'\$'\\002'" \
  "plain")
for style in shell-escape shell-escape-always; do
  T --quoting-style="$style" -tf a.tar > out 2> err
  rc=$?
  got=$(sort out)
  exp=$want
  if [[ $style == shell-escape-always ]]; then
    exp=$(printf '%s\n' "$want" | sed "s/^plain$/'plain'/")
  fi
  if [[ $rc -eq 0 && ! -s err && $got == "$exp" ]]; then
    ok "$style"
  else
    no "$style rc=$rc"
    echo "  got:"; printf '    %s\n' "$got"
    echo "  want:"; printf '    %s\n' "$exp"
    echo "  err: $(head -c 200 err)"
  fi
done
echo "r100-a4-001: $pass passed, $fail failed"
(( fail == 0 ))
