#!/usr/bin/env bash
# tests/file-mpeg-audio.sh [BINARY]
# r99-a5-010: MPEG audio streams without an ID3 tag (MP3, MP2, layer I) and
# AAC ADTS streams are named as file 5.46 names them ("MPEG ADTS, layer
# III, v1, 128 kbps, 44.1 kHz, JntStereo", "MPEG ADTS, AAC, v4 LC, 44.1
# kHz, stereo"), with their MIME types. They used to be "data". The
# installed magic database is hidden, so the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-mpeg-audio: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-mpeg-audio: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-mpeg-audio: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-mpeg-audio.XXXXXX")
trap 'rm -rf "$work"' EXIT

names=() want=() wmime=()
# fx NAME HEADER DESC MIME: HEADER (printf escapes) then 400 zero bytes.
fx(){ { printf -- "$2"; head -c 400 /dev/zero; } > "$work/$1"; names+=("$1"); want+=("$3"); wmime+=("$4"); }
M=audio/mpeg AAC=audio/x-hx-aac-adts
fx a.mp3 '\377\373\220\144' 'MPEG ADTS, layer III, v1, 128 kbps, 44.1 kHz, JntStereo' $M
fx crc.mp3 '\377\372\340\300' 'MPEG ADTS, layer III, v1, 320 kbps, 44.1 kHz, Monaural' $M
fx a.mp2 '\377\375\224\000' 'MPEG ADTS, layer II, v1, 160 kbps, 48 kHz, Stereo' $M
fx low.mp2 '\377\374\030\200' 'MPEG ADTS, layer II, v1,  32 kbps, 32 kHz, 2x Monaural' $M
fx v2.mp3 '\377\363\040\304' 'MPEG ADTS, layer III, v2,  16 kbps, 22.05 kHz, Monaural' $M
fx v2.mp2 '\377\365\344\100' 'MPEG ADTS, layer II, v2, 160 kbps, 24 kHz, JntStereo' $M
fx v2.mp1 '\377\367\020\100' 'MPEG ADTS, layer I, v2,  32 kbps, 22.05 kHz, JntStereo' $M
fx v25.mp3 '\377\343\340\200' 'MPEG ADTS, layer III,  v2.5, 160 kbps, 11.025 kHz, 2x Monaural' $M
fx a.aac '\377\361\120\200\002\037\374' 'MPEG ADTS, AAC, v4 LC, 44.1 kHz, stereo' $AAC
fx ltp.aac '\377\361\374\100' 'MPEG ADTS, AAC, v4 LTP, monaural' $AAC
fx v2.aac '\377\371\300\000' 'MPEG ADTS, AAC, v2, 96 kHz' $AAC
fx main.aac '\377\371\015\300' 'MPEG ADTS, AAC, v2 Main, 48 kHz, surround + side' $AAC
# A free or bad bit rate names nothing for layer III v1.
fx free.mp3 '\377\373\360\000abc' 'data' application/octet-stream

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for f in "$@"; do printf "%s\t%s\t%s\n" "$f" "$(file -b "$f")" "$(file -b --mime-type "$f")"; done'
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$inner" sh "${names[@]}" \
    >"$work/out" 2>"$work/err"; then
  no "file runs on the fixtures: $(head -c 300 "$work/err")"
fi

for i in "${!names[@]}"; do
  n=${names[i]}
  line=$(grep -m1 "^$n"$'\t' "$work/out" || true)
  IFS=$'\t' read -r _ d m <<<"$line"
  if [[ $d == "${want[i]}" && $m == "${wmime[i]}" ]]; then ok "$n: $d ($m)"
  else no "$n: got '$d' ($m) want '${want[i]}' (${wmime[i]})"; fi
done

echo "file-mpeg-audio: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
