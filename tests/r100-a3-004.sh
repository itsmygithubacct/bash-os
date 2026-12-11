#!/bin/bash
# r100-a3-004: file names glTF, Protracker, GPT, PlaySID, and SoundFont.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "r100-a3-004: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "r100-a3-004: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "r100-a3-004: SKIP (no bwrap)"; exit 0; }
work=$(mktemp -d "${TMPDIR:-/tmp}/r100-a3-004.XXXXXX")
trap 'rm -rf "$work"' EXIT
printf 'glTF\002\000\000\000' > "$work/glb"
dd if=/dev/zero bs=1080 count=1 status=none > "$work/mod"
printf 'M.K.' >> "$work/mod"
printf 'EFI PART' > "$work/gpt"
dd if=/dev/zero bs=1 count=8 status=none >> "$work/gpt"
printf 'PSID' > "$work/sid"
dd if=/dev/zero bs=1 count=4 status=none >> "$work/sid"
printf 'RIFF\000\000\000\000sfbk' > "$work/sf2"
pass=0 fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
inner='PATH=
want(){ got=$(file -b -- "$1"); case $got in $2) echo "OK $1 $got";; *) echo "BAD $1 got=$got want=$2";; esac; }
want glb "glTF binary model, version 2"
want mod "4-channel Protracker module sound data"
want gpt "GPT data structure (nonstandard: at LBA 0), version 0.0, disk size: 1 sectors (sector size unknown)"
want sid "PlaySID v2.2+ (AMIGA) sidtune"
want sf2 "RIFF (little-endian) data, SoundFont/Bank"'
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
echo "r100-a3-004: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
