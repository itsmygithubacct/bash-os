#!/bin/bash
# r100-a3-006: sentences that begin with DDS or FWS stay text. A DDS header
# whose size field is 124 is still a DirectDraw surface.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "r100-a3-006: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "r100-a3-006: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "r100-a3-006: SKIP (no bwrap)"; exit 0; }
work=$(mktemp -d "${TMPDIR:-/tmp}/r100-a3-006.XXXXXX")
trap 'rm -rf "$work"' EXIT
printf 'DDS is a sentence about disks\n' > "$work/dds.txt"
printf 'FWS version nine\n' > "$work/fws.txt"
printf 'DDS \174\000\000\000' > "$work/dds.bin"
dd if=/dev/zero bs=1 count=16 status=none >> "$work/dds.bin"
pass=0 fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
inner='PATH=
sentence(){
  got=$(file -b -- "$1")
  case $got in
    *text*) ;;
    *) echo "BAD $1 not text: $got"; return ;;
  esac
  case $got in
    *DirectDraw*|*Macromedia*|*Flash*) echo "BAD $1 format: $got" ;;
    *) echo "OK $1 $got" ;;
  esac
}
sentence dds.txt
sentence fws.txt
got=$(file -b -- dds.bin)
case $got in
  "Microsoft DirectDraw Surface"*) echo "OK dds.bin $got" ;;
  *) echo "BAD dds.bin $got" ;;
esac'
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
echo "r100-a3-006: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
