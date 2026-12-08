#!/usr/bin/env bash
# tests/file-media-details.sh [BINARY]
# r98-a5-004: BMP images, WAVE audio, Java class files and MIDI files carry
# the header fields file 5.46 decodes ("PC bitmap, Windows 3.x format,
# 2 x 2 x 24, ...", "RIFF (little-endian) data, WAVE audio, Microsoft PCM,
# 16 bit, stereo 44100 Hz", "compiled Java class data, version 52.0 (Java
# 1.8)", "Standard MIDI data (format 1) using 2 tracks at 1/480"), with their
# MIME types. They used to be "BMP image", "WAVE audio", "Java class data"
# and "Standard MIDI data". Unknown BMP header sizes and Java class
# versions up to 30 are "data", as in 5.46. The installed magic database is hidden, so the
# curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-media-details: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-media-details: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-media-details: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-media-details.XXXXXX")
trap 'rm -rf "$work"' EXIT

# le VALUE BYTES: VALUE little-endian; be likewise big-endian.
le(){ local s='' i; for ((i = 0; i < $2; i++)); do s+=$(printf '\\%03o' $(($1 >> (8 * i) & 255))); done; printf "$s"; }
be(){ local s='' i; for ((i = $2 - 1; i >= 0; i--)); do s+=$(printf '\\%03o' $(($1 >> (8 * i) & 255))); done; printf "$s"; }
# bmp3 OUT W H BPP COMPRESSION: a Windows 3.x BMP with 16 bytes of pixels.
bmp3(){ { printf BM; le 70 4; le 0 4; le 54 4; le 40 4; le "$2" 4; le "$3" 4; le 1 2; le "$4" 2
          le "$5" 4; le 16 4; le 2835 4; le 2835 4; le 0 4; le 0 4; le 0 16; } > "$work/$1"; }
# wav OUT [CHUNK...]: 16-bit stereo 44100 Hz PCM after any CHUNK bytes.
wav(){ local out=$1; shift
       { printf 'RIFF'; le 136 4; printf 'WAVE'; printf "${1-}"; printf 'fmt '; le 16 4; le 1 2; le 2 2
         le 44100 4; le 176400 4; le 4 2; le 16 2; printf data; le 100 4; le 0 100; } > "$work/$out"; }
# class OUT MINOR MAJOR
class(){ { printf '\312\376\272\276'; be "$2" 2; be "$3" 2; le 0 16; } > "$work/$1"; }
# midi OUT FORMAT TRACKS DIVISION
midi(){ { printf 'MThd'; be 6 4; be "$2" 2; be "$3" 2; be "$4" 2; printf 'MTrk'; be 4 4; printf '\0\377\057\0'; } > "$work/$1"; }

names=() want=() wmime=()
fx(){ names+=("$1"); want+=("$2"); wmime+=("$3"); }
bmp3 a.bmp 2 2 24 0
fx a.bmp 'PC bitmap, Windows 3.x format, 2 x 2 x 24, image size 16, resolution 2835 x 2835 px/m, cbSize 70, bits offset 54' image/bmp
bmp3 topdown.bmp 2 -2 8 1
fx topdown.bmp 'PC bitmap, Windows 3.x format, 2 x -2 x 8, 1 compression, image size 16, resolution 2835 x 2835 px/m, cbSize 70, bits offset 54' image/bmp
{ printf BM; le 42 4; le 3 2; le 4 2; le 26 4; le 12 4; le 640 2; le 480 2; le 1 2; le 8 2; le 0 16; } > "$work/os2.bmp"
fx os2.bmp 'PC bitmap, OS/2 1.x format, 640 x 480 x 8, hotspot 3x4, cbSize 42, bits offset 26' image/bmp
printf 'BM\066\000\000\000\000\000\000\000\066\000\000\000\050\000\000\000' > "$work/short.bmp"
fx short.bmp 'PC bitmap, Windows 3.x format, cbSize 54, bits offset 54' image/bmp
wav a.wav
fx a.wav 'RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 44100 Hz' audio/x-wav
# riff-walk steps over a LIST chunk to the fmt chunk.
wav list.wav 'LIST\012\0\0\0INFOabcdef'
fx list.wav 'RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 44100 Hz' audio/x-wav
wav junk.wav 'JUNK\004\0\0\0\0\0\0\0'
fx junk.wav 'RIFF (little-endian) data, WAVE audio' audio/x-wav
class A.class 0 52
fx A.class 'compiled Java class data, version 52.0 (Java 1.8)' application/x-java-applet
class B.class 0 65
fx B.class 'compiled Java class data, version 65.0 (Java SE 21)' application/x-java-applet
class C.class 3 45
fx C.class 'compiled Java class data, version 45.3' application/x-java-applet
midi a.mid 1 2 480
fx a.mid 'Standard MIDI data (format 1) using 2 tracks at 1/480' audio/midi
midi b.mid 0 1 96
fx b.mid 'Standard MIDI data (format 0) using 1 track at 1/96' audio/midi
# file 5.46 names nothing for a DIB header size it does not know, nor for
# 0xCAFEBABE that is neither a Mach-O universal binary (1 to 19
# architectures) nor a Java class of version 31 or later: "data".
for hs in 0 1 4294967295; do
  { printf BM; le 70 4; le 0 4; le 54 4; le $hs 4; le 2 4; le 2 4; le 1 2; le 24 2; le 0 40; } > "$work/hs$hs.bmp"
  fx hs$hs.bmp data application/octet-stream
done
for v in 20 21 30; do
  class v$v.class 0 $v
  fx v$v.class data application/octet-stream
done
# A Mach-O universal binary shares Java's magic number and keeps the
# curated table's shorter label (file 5.46 lists its architectures).
class fat 0 2
fx fat 'Mach-O universal binary' application/octet-stream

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

echo "file-media-details: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
