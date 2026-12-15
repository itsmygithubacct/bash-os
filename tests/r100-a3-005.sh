#!/bin/bash
# r100-a3-005: file --extension reports gz for gzip and Z for compress.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "r100-a3-005: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "r100-a3-005: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "r100-a3-005: SKIP (no bwrap)"; exit 0; }
work=$(mktemp -d "${TMPDIR:-/tmp}/r100-a3-005.XXXXXX")
trap 'rm -rf "$work"' EXIT
printf 'hello\n' | gzip > "$work/g.gz"
printf '\037\235\220' > "$work/z.Z"
pass=0 fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
inner='PATH=
eg=$(file -b --extension -- g.gz)
ez=$(file -b --extension -- z.Z)
case $eg in gz|gz/*) echo "OK gzip $eg";; *) echo "BAD gzip $eg";; esac
case $ez in Z) echo "OK compress $ez";; *) echo "BAD compress $ez";; esac'
bwrap --die-with-parent --unshare-user --clearenv \
  --setenv LC_ALL C --setenv HOME /nonexistent \
  --ro-bind / / --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
  --bind "$work" "$work" --chdir "$work" \
  -- "$BX" --noprofile --norc -c "$inner" >"$work/out" 2>"$work/err" || no "file run: $(head -c 200 "$work/err")"
while read -r line; do
  case $line in
    OK*) ok "$line" ;;
    BAD*) no "$line" ;;
  esac
done <"$work/out"
echo "r100-a3-005: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
