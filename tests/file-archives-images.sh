#!/usr/bin/env bash
# tests/file-archives-images.sh [BINARY]
# r134-a3-025: tar archives without the ustar mark, binary cpio, ar, Debian
# packages, Zstandard and LZ4 frames, Exif in JPEG, TIFF, ID3 and Ogg streams
# are described as file 5.46 describes them. The installed magic database is
# hidden, so the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-archives-images: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-archives-images: SKIP (file is not a builtin)"; exit 0; }
for c in bwrap python3; do
  command -v $c >/dev/null || { echo "file-archives-images: SKIP (no $c)"; exit 0; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/file-archives-images.XXXXXX")
trap 'rm -rf "$work"' EXIT

python3 -I - "$work" <<'P' || exit 1
import io, os, struct, sys, tarfile
os.chdir(sys.argv[1])
def w(name, data):
    with open(name, 'wb') as f: f.write(data)
def ar(*members):
    out = b'!<arch>\n'
    for n, d in members:
        out += n.ljust(16).encode() + b'0           0     0     100644  ' + str(len(d)).ljust(10).encode() + b'`\n' + d + b'\n' * (len(d) & 1)
    return out
def ogg(packet): return b'OggS\0\2' + b'\0' * 8 + b'\1\2\3\4' + b'\0' * 4 + b'CRC!\1' + bytes([len(packet)]) + packet
def opus(ch, family): return ogg(b'OpusHead' + bytes([1, ch]) + struct.pack('<HIh', 312, 48000, 0) + bytes([family]))
def tiff(e, *entries):
    out = (b'MM\0*' if e == '>' else b'II*\0') + struct.pack(e + 'IH', 8, len(entries)); data = b''
    base = 14 + 12 * len(entries)
    for tag, kind, value in entries:
        if isinstance(value, bytes):
            out += struct.pack(e + 'HHII', tag, kind, len(value), base + len(data)); data += value
        elif kind == 3: out += struct.pack(e + 'HHIHH', tag, kind, 1, value, 0)
        else: out += struct.pack(e + 'HHII', tag, kind, 1, value)
    return out + b'\0' * 4 + data
def seg(mark, body): return b'\xff' + bytes([mark]) + struct.pack('>H', len(body) + 2) + body
frame = seg(0xc0, b'\x08\0\x1e\0\x28\3' + b'\1\x22\0\2\x11\1\3\x11\1') + b'\xff\xda\0\0'
jfif = seg(0xe0, b'JFIF\0\1\1\0\0\1\0\1\0\0')
exif = seg(0xe1, b'Exif\0\0' + tiff('>', (0x10f, 2, b'Maker\0'), (0x110, 2, b'Model X\0'), (0x112, 3, 1), (0x11a, 5, 99), (0x132, 2, b'2020:01:02 03:04:05\0'), (0x8769, 4, 9), (0x8825, 4, 9), (0x9999, 3, 1), (0x112, 3, 3)))
mp3 = b'\xff\xfb\x90\x64' + b'\0' * 400
def id3(flags, body): return b'ID3\3\0' + bytes([flags, 0, 0, 0, 10]) + b'\0' * 10 + body

h = bytearray(tarfile.TarInfo('a').tobuf(tarfile.USTAR_FORMAT)); h[257:265] = b'\0' * 8; h[148:156] = b' ' * 8
h[148:156] = b'%06o\0 ' % sum(h)
w('v7.tar', bytes(h) + b'\0' * 1024)
fields = (0o70707, 113, 7, 0o100644, 1001, 100, 2, 0, 0x386d, 0x4380, 2, 1, 4)
w('bin.cpio', struct.pack('<13H', *fields) + b'a\0'); w('be.cpio', struct.pack('>13H', *fields) + b'a\0')
for n, m in ('newc', b'070701'), ('crc', b'070702'), ('odc', b'070707'): w(n + '.cpio', m + b'0' * 100)
w('l.a', ar(('a/', b'x'))); w('sym.a', ar(('__.SYMDEF', b'x')))
w('thin.a', b'!<thin>\n' + b' ' * 60 + b'\0\0\0\2')
for c in '.gz', '.xz', '.zst', '': w('p%s.deb' % c, ar(('debian-binary', b'2.0\n'), ('control.tar' + c, b'x' * 30), ('data.tar' + c, b'y')))
w('a.zst', b'\x28\xb5\x2f\xfd\x20\1'); w('id.zst', b'\x28\xb5\x2f\xfd\x22\x34\x12\1'); w('old.zst', b'\x25\xb5\x2f\xfd\x20\1')
w('dict', b'\x37\xa4\x30\xec\1\0\0\0xx'); w('a.lz4', b'\x04\x22\x4d\x18\x64\x40\xa7'); w('legacy.lz4', b'\x02\x21\x4c\x18xx')
w('exif.jpg', b'\xff\xd8' + jfif + exif + seg(0xfe, b'hello') + frame); w('first.jpg', b'\xff\xd8' + exif + frame)
w('lossless.jpg', b'\xff\xd8' + jfif + frame.replace(b'\xff\xc0', b'\xff\xc3'))
w('a.tif', tiff('<', (0x100, 3, 40), (0x101, 3, 30), (0x103, 3, 5), (0x106, 3, 2), (0x111, 4, 8), (0x112, 3, 2), (0x131, 2, b'soft\1\0')))
w('id3.mp3', id3(0x60, mp3)); w('id3.flac', id3(0, b'fLaC\0\0\0\x22' + b'\0' * 40)); w('id3.none', id3(0, b''))
w('a.opus', opus(2, 0)); w('six.opus', opus(6, 1)); w('raw.opus', opus(4, 255))
w('flac.oga', ogg(b'\x7fFLAC\1\0')); w('theora.ogv', ogg(b'\x80theora\3\2\1')); w('speex.spx', ogg(b'Speex   1.2')); w('junk.ogg', ogg(b'junk'))
P

names=() want=() wmime=()
fx(){ names+=("$1"); want+=("$2"); wmime+=("$3"); }
fx a.lz4 'LZ4 compressed data (v1.4+)' application/x-lz4
fx a.opus 'Ogg data, Opus audio, version 0.1, stereo, 48000 Hz (Input Sample Rate)' audio/ogg
fx a.tif 'TIFF image data, little-endian, direntries=7, width=40, height=30, compression=LZW, PhotometricInterpretation=RGB, orientation=[*2*], software=soft\001' image/tiff
fx a.zst 'Zstandard compressed data (v0.8+), Dictionary ID: None' application/zstd
fx be.cpio 'byte-swapped cpio archive; device 113, inode 7, mode 100644, uid 1001, gid 100, 2 links, modified Sat Jan  1 00:00:00 2000, 65540 bytes "a"' application/x-cpio
fx bin.cpio 'cpio archive; device 113, inode 7, mode 100644, uid 1001, gid 100, 2 links, modified Sat Jan  1 00:00:00 2000, 65540 bytes "a"' application/x-cpio
fx crc.cpio 'ASCII cpio archive (SVR4 with CRC)' application/x-cpio
fx dict 'Zstandard dictionary (ID 1)' application/x-std-dictionary
fx exif.jpg 'JPEG image data, JFIF standard 1.01, aspect ratio, density 1x1, segment length 16, Exif Standard: [TIFF image data, big-endian, direntries=9, manufacturer=Maker, model=Model X, orientation=upper-left, xresolution=99, datetime=2020:01:02 03:04:05, GPS-Data], comment: "hello", baseline, precision 8, 40x30, components 3' image/jpeg
fx first.jpg 'JPEG image data, Exif standard: [TIFF image data, big-endian, direntries=9, manufacturer=Maker, model=Model X, orientation=upper-left, xresolution=99, datetime=2020:01:02 03:04:05, GPS-Data], baseline, precision 8, 40x30, components 3' image/jpeg
fx flac.oga 'Ogg data, FLAC audio' audio/ogg
fx id.zst 'Zstandard compressed data (v0.8+), Dictionary ID: 4660' application/zstd
fx id3.flac 'Audio file with ID3 version 2.3.0, contains:\012- FLAC audio bitstream data, mono, length unknown' audio/flac
fx id3.mp3 'Audio file with ID3 version 2.3.0, extended header, experimental, contains: MPEG ADTS, layer III, v1, 128 kbps, 44.1 kHz, JntStereo' audio/mpeg
fx id3.none 'Audio file with ID3 version 2.3.0' application/octet-stream
fx junk.ogg 'Ogg data' application/octet-stream
fx l.a 'current ar archive' application/x-archive
fx legacy.lz4 'LZ4 compressed data (v0.1-v0.9)' application/x-lz4
fx lossless.jpg 'JPEG image data, JFIF standard 1.01, aspect ratio, density 1x1, segment length 16' image/jpeg
fx newc.cpio 'ASCII cpio archive (SVR4 with no CRC)' application/x-cpio
fx odc.cpio 'ASCII cpio archive (pre-SVR4 or odc)' application/x-cpio
fx old.zst 'Zstandard compressed data (v0.5)' application/zstd
fx p.deb 'Debian binary package (format 2.0), with control.tar    ' application/vnd.debian.binary-package
fx p.gz.deb 'Debian binary package (format 2.0), with control.tar.gz , data compression gz' application/vnd.debian.binary-package
fx p.xz.deb 'Debian binary package (format 2.0), with control.tar.xz , data compression xz' application/vnd.debian.binary-package
fx p.zst.deb 'Debian binary package (format 2.0), with control.tar.zst, data compression zst' application/vnd.debian.binary-package
fx raw.opus 'Ogg data, Opus audio, version 0.1, 4 channels, 48000 Hz (Input Sample Rate)' audio/ogg
fx six.opus 'Ogg data, Opus audio, version 0.1, 5.1 surround, 48000 Hz (Input Sample Rate)' audio/ogg
fx speex.spx 'Ogg data, Speex audio' audio/ogg
fx sym.a 'current ar archive random library' application/x-archive
fx theora.ogv 'Ogg data, Theora video' video/ogg
fx thin.a 'thin archive with 2 symbol entries' application/octet-stream
fx v7.tar 'tar archive' application/x-tar

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for f in "$@"; do printf "%s\t%s\t%s\n" "$f" "$(file -b "$f")" "$(file -b --mime-type "$f")"; done'
if ! bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv TZ UTC --setenv HOME /nonexistent \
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

echo "file-archives-images: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
