#!/usr/bin/env bash
# tests/file-flac-ogg.sh [BINARY]
# r99-a5-011: FLAC and Ogg Vorbis files carry the stream fields file 5.46
# prints: "FLAC audio bitstream data, 16 bit, stereo, 44.1 kHz, length
# unknown" and "Ogg data, Vorbis audio, stereo, 44100 Hz, ~128000 bps,
# created by: Xiph.Org libVorbis I (1.3.5)", with their MIME types. They
# used to be "FLAC audio" and "Ogg Vorbis audio". The installed magic
# database is hidden, so the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-flac-ogg: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-flac-ogg: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-flac-ogg: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-flac-ogg.XXXXXX")
trap 'rm -rf "$work"' EXIT

# le VALUE BYTES: VALUE little-endian.
le(){ local s='' i; for ((i = 0; i < $2; i++)); do s+=$(printf '\\%03o' $(($1 >> (8 * i) & 255))); done; printf "$s"; }
z(){ head -c "$1" /dev/zero; }
# page PAYLOAD-FILE: an Ogg page holding one packet.
page(){ local n; n=$(stat -c %s "$1"); printf 'OggS\0\002'; z 8; printf '\001\0\0\0'; z 8; printf '\001'; le "$n" 1; cat "$1"; }
# ident CH RATE MAX NOMINAL MIN: a Vorbis identification header.
ident(){ printf '\001vorbis'; le 0 4; le "$1" 1; le "$2" 4; le "$3" 4; le "$4" 4; le "$5" 4; printf '\270\001'; }
comment(){ printf '\003vorbis'; le ${#1} 4; printf '%s' "$1"; z 5; }

names=() want=() wmime=()
fx(){ names+=("$1"); want+=("$2"); wmime+=("$3"); }
F='FLAC audio bitstream data' O='Ogg data, Vorbis audio'

{ printf 'fLaC\200\0\0\042\020\0\020\0'; z 6; printf '\012\304\102\360'; z 4; z 16; } > "$work/a.flac"
fx a.flac "$F, 16 bit, stereo, 44.1 kHz, length unknown" audio/flac
{ printf 'fLaC\200\0\0\042\020\0\020\0'; z 6; printf '\027\160\001\160'; le 0 1; printf '\001\342\100'; z 16; } > "$work/b.flac"
fx b.flac "$F, 24 bit, mono, 96 kHz, 123456 samples" audio/flac
{ printf 'fLaC\001\0\0\042'; z 40; } > "$work/ver.flac"
fx ver.flac "$F, unknown version" audio/flac
ident 2 44100 0 0 0 > "$work/i"; { page "$work/i"; z 20; } > "$work/a.ogg"
fx a.ogg "$O, stereo, 44100 Hz, ~0 bps" audio/ogg
ident 2 44100 320000 192000 96000 > "$work/i"; { page "$work/i"; z 20; } > "$work/vbr.ogg"
fx vbr.ogg "$O, stereo, 44100 Hz, <96000 ~192000 >320000 bps" audio/ogg
ident 6 48000 0 128000 0 > "$work/i"; comment 'Xiph.Org libVorbis I 20150105' > "$work/c"
{ page "$work/i"; page "$work/c"; z 40; } > "$work/enc.ogg"
fx enc.ogg "$O, 6 channels, 48000 Hz, ~128000 bps, created by: Xiph.Org libVorbis I (1.3.5)" audio/ogg
ident 1 22050 -1 -1 -1 > "$work/i"; comment 'Xiphophorus libVorbis I 20010813' > "$work/c"
{ page "$work/i"; page "$work/c"; z 40; } > "$work/old.ogg"
fx old.ogg "$O, mono, 22050 Hz, bps, created by: Xiphophorus libVorbis I (1.0 RC2)" audio/ogg
# The bit rates need 12 bytes from offset 48; a file ending sooner stops
# at the rate.
ident 2 44100 0 0 0 | head -c 29 > "$work/i"; page "$work/i" > "$work/short.ogg"
fx short.ogg "$O, stereo, 44100 Hz" audio/ogg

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

echo "file-flac-ogg: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
