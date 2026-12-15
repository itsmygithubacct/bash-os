#!/usr/bin/env bash
# tests/file-android-packages.sh [BINARY]
# r99-a5-002: Android packages are named as file 5.46 names them, by the
# first member of the Zip archive ("Android package (APK), with
# AndroidManifest.xml", "... with classes.dex", "... with MANIFEST.MF and
# resources.arsc", ...) and ", with APK Signing Block" when the signing
# block sits before the central directory; a first member
# META-INF/MANIFEST.MF without Android members near the end is a "Java
# archive data (JAR)". They used to be "Zip archive data, made by ...".
# The installed magic database is hidden, so the curated table answers.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-android-packages: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-android-packages: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-android-packages: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "${TMPDIR:-/tmp}/file-android-packages.XXXXXX")
trap 'rm -rf "$work"' EXIT

# le VALUE BYTES: VALUE little-endian.
le(){ local s='' i; for ((i = 0; i < $2; i++)); do s+=$(printf '\\%03o' $(($1 >> (8 * i) & 255))); done; printf "$s"; }
# zipw OUT NAME DATA [NAME DATA]...: a stored Zip archive (CRCs left 0),
# every member dated 2020-01-01 00:00. With blk set, those bytes go
# between the last member and the central directory.
blk=
zipw(){
  local out=$1 nm dt off=0 cnt=0
  shift
  : > "$out"; : > "$out.cd"
  while (($#)); do
    nm=$1 dt=$2; shift 2
    { printf 'PK\003\004'; le 20 2; le 0 2; le 0 2; le 0 2; le 20513 2; le 0 4
      le ${#dt} 4; le ${#dt} 4; le ${#nm} 2; le 0 2; printf '%s%s' "$nm" "$dt"; } >> "$out"
    { printf 'PK\001\002'; le 788 2; le 20 2; le 0 2; le 0 2; le 0 2; le 20513 2; le 0 4
      le ${#dt} 4; le ${#dt} 4; le ${#nm} 2; le 0 2; le 0 2; le 0 2; le 0 2; le $((0100600 << 16)) 4
      le $off 4; printf '%s' "$nm"; } >> "$out.cd"
    off=$((off + 30 + ${#nm} + ${#dt})); cnt=$((cnt + 1))
  done
  printf '%s' "$blk" >> "$out"; off=$((off + ${#blk}))
  local cds; cds=$(stat -c %s "$out.cd")
  cat "$out.cd" >> "$out"; rm -f "$out.cd"
  { printf 'PK\005\006'; le 0 2; le 0 2; le $cnt 2; le $cnt 2; le "$cds" 4; le $off 4; le 0 2; } >> "$out"
}

names=() want=() wmime=()
fx(){ names+=("$1"); want+=("$2"); wmime+=("$3"); }
A='Android package (APK), with' AM=application/vnd.android.package-archive
pad=$(printf '%2000s' '')

zipw "$work/a.apk" AndroidManifest.xml x classes.dex dex
fx a.apk "$A AndroidManifest.xml" $AM
zipw "$work/dex.apk" classes.dex dex AndroidManifest.xml x
fx dex.apk "$A classes.dex" $AM
zipw "$work/gradle.apk" META-INF/com/android/build/gradle/app-metadata.properties x
fx gradle.apk "$A gradle app-metadata.properties" $AM
zipw "$work/arsc.apk" META-INF/MANIFEST.MF M pad "$pad" lib/armeabi/a.so d resources.arsc r
fx arsc.apk "$A MANIFEST.MF and resources.arsc" $AM
zipw "$work/mdex.apk" META-INF/MANIFEST.MF M classes.dex d pad "$pad"
fx mdex.apk "$A MANIFEST.MF and classes.dex" $AM
zipw "$work/lib.apk" META-INF/MANIFEST.MF M pad "$pad" lib/armeabi/a.so d
fx lib.apk "$A MANIFEST.MF and armeabi lib" $AM
zipw "$work/res.apk" META-INF/MANIFEST.MF M pad "$pad" res/drawable/a.png d
fx res.apk "$A MANIFEST.MF and drawables" $AM
zipw "$work/a.jar" META-INF/MANIFEST.MF M a.class "$pad"
fx a.jar 'Java archive data (JAR)' application/java-archive
blk=$(printf '%8sAPK Sig Block 42' '')
zipw "$work/signed.apk" AndroidManifest.xml x
fx signed.apk "$A AndroidManifest.xml, with APK Signing Block" $AM
zipw "$work/signed-dex.apk" META-INF/MANIFEST.MF M classes.dex d pad "$pad"
fx signed-dex.apk "$A MANIFEST.MF and classes.dex, with APK Signing Block" $AM
blk=
{ printf 'PK\003\004\0\0\0\0\0\0\041\010\041\002'; printf '%100s' '' | tr ' ' '\0'; } > "$work/zf.apk"
fx zf.apk "$A zipflinger virtual entry" $AM
# Near misses stay Zip archives: a META-INF/MANIFEST.MF archive under 512
# bytes, a gradle name that differs, an OpenDocument stays itself.
zipw "$work/small.jar" META-INF/MANIFEST.MF M classes.dex d
fx small.jar 'Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Jan 01 2020 00:00:00, uncompressed size 1, method=store' application/zip
zipw "$work/gradle2" META-INF/com/android/build/gradle/app-metadataXproperties x
fx gradle2 'Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Jan 01 2020 00:00:00, uncompressed size 1, method=store' application/zip
zipw "$work/a.odt" mimetype application/vnd.oasis.opendocument.text
fx a.odt 'OpenDocument Text' application/vnd.oasis.opendocument.text

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

inner='PATH=
for f in "$@"; do printf "%s\t%s\t%s\t%s\n" "$f" "$(file -b "$f")" "$(file -b --mime-type "$f")" "$(file -b - < "$f")"; done'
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
  IFS=$'\t' read -r _ d m s <<<"$line"
  if [[ $d == "${want[i]}" && $m == "${wmime[i]}" && $s == "$d" ]]; then ok "$n: $d ($m)"
  else no "$n: got '$d' ($m) stdin '$s' want '${want[i]}' (${wmime[i]})"; fi
done

echo "file-android-packages: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
