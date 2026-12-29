#!/usr/bin/env bash
# tests/file-default-magic.sh [BINARY]
# r74-c1-001: default --mime-type uses the installed magic database.
# A missing /usr/lib/file/magic.mgc must not count as a successful load,
# so /usr/share/misc/magic.mgc is used. Descriptions use the same database as MIME queries.
# file -l still exits 0 and starts with "Set 0:" when a database is present.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "file-default-magic: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "file-default-magic: SKIP (file is not a builtin)"; exit 0; }

hostdb=
for candidate in /usr/lib/file/magic.mgc /usr/share/misc/magic.mgc; do
  if [[ -f $candidate && -r $candidate ]]; then hostdb=$candidate; break; fi
done
[[ -n $hostdb ]] || { echo "file-default-magic: SKIP (no host magic.mgc to copy)"; exit 0; }
command -v bwrap >/dev/null || { echo "file-default-magic: SKIP (no bwrap)"; exit 0; }

work=$(mktemp -d "$HERE/build/.file-magic.XXXXXX")
trap 'rm -rf "$work"' EXIT
cp -a "$hostdb" "$work/magic.mgc"
: > "$work/empty.mgc"
printf '#include <stdio.h>\nint main(void) { puts("hello"); }\n' > "$work/source.c"
printf '%s\n' '--- a/name' '+++ b/name' '@@ -1 +1 @@' '-old' '+new' > "$work/change.diff"
printf 'P2\n1 1\n255\n0\n' > "$work/image.pgm"

pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }

# Prints c= d= ec= ed= desc= list_rc= list_first= on stdout.
inner='PATH=
set -u
c=$(file -b --mime-type source.c); printf "c=%s\n" "$c"
d=$(file -b --mime-type change.diff); printf "d=%s\n" "$d"
ec=$(file -b --mime-type -m /usr/share/misc/magic.mgc source.c); printf "ec=%s\n" "$ec"
ed=$(file -b --mime-type -m /usr/share/misc/magic.mgc change.diff); printf "ed=%s\n" "$ed"
desc=$(file -b image.pgm); printf "desc=%s\n" "$desc"
printf "%s\n" source.c change.diff > names
printf "%s\n" image.pgm > pnames
file -b --mime-type -f names > batch
{
  IFS= read -r b1 || b1=
  IFS= read -r b2 || b2=
} < batch
printf "b1=%s\n" "$b1"
printf "b2=%s\n" "$b2"
file -b --mime -f names > mimebatch
IFS= read -r bm < mimebatch || bm=
printf "bm=%s\n" "$bm"
file -b --mime-type --files-from=names > from
{
  IFS= read -r f1 || f1=
  IFS= read -r f2 || f2=
} < from
printf "f1=%s\n" "$f1"
printf "f2=%s\n" "$f2"
file -b --mime-type -m /usr/share/misc/magic.mgc -f names > embatch
IFS= read -r em < embatch || em=
printf "em=%s\n" "$em"
bdesc=$(file -b -f pnames); printf "bdesc=%s\n" "$bdesc"
file -l > list
printf "list_rc=%s\n" "$?"
IFS= read -r line < list
printf "list_first=%s\n" "$line"
'

ns() {
  local tag=$1
  shift
  local out=$work/out-$tag err=$work/err-$tag
  if ! bwrap --die-with-parent --unshare-user --clearenv \
      --setenv LC_ALL C --setenv HOME /nonexistent \
      --ro-bind / / \
      "$@" \
      --bind "$work" "$work" --chdir "$work" \
      -- "$BX" --noprofile --norc -c "$inner" \
      >"$out" 2>"$err"
  then
    no "$tag: command failed"
    sed -n '1,20p' "$err" "$out"
    return 1
  fi
  if [[ -s $err ]]; then
    no "$tag: unexpected stderr"
    sed -n '1,20p' "$err"
    return 1
  fi
  return 0
}

field() {
  local file=$1 key=$2
  sed -n "s/^${key}=//p" "$file" | head -n 1
}

expect_mime() {
  local tag=$1
  local out=$work/out-$tag
  local c d ec ed desc
  c=$(field "$out" c); d=$(field "$out" d)
  ec=$(field "$out" ec); ed=$(field "$out" ed)
  desc=$(field "$out" desc)
  local b1 b2 bm f1 f2 em bdesc
  b1=$(field "$out" b1); b2=$(field "$out" b2)
  bm=$(field "$out" bm)
  f1=$(field "$out" f1); f2=$(field "$out" f2)
  em=$(field "$out" em); bdesc=$(field "$out" bdesc)
  [[ $c == text/x-c && $d == text/x-diff ]] && ok "$tag: default MIME" || no "$tag: default MIME c=$c d=$d"
  [[ $ec == text/x-c && $ed == text/x-diff ]] && ok "$tag: explicit -m MIME" || no "$tag: explicit -m ec=$ec ed=$ed"
  [[ $c == "$ec" && $d == "$ed" ]] && ok "$tag: default matches -m" || no "$tag: default differs from -m"
  [[ $b1 == text/x-c && $b2 == text/x-diff ]] && ok "$tag: batch MIME" || no "$tag: batch MIME b1=$b1 b2=$b2"
  [[ $bm == text/x-c\;* ]] && ok "$tag: batch --mime" || no "$tag: batch --mime bm=$bm"
  [[ $f1 == text/x-c && $f2 == text/x-diff ]] && ok "$tag: files-from MIME" || no "$tag: files-from f1=$f1 f2=$f2"
  [[ $em == text/x-c && $b1 == "$em" ]] && ok "$tag: batch matches -m" || no "$tag: batch differs from -m em=$em"
  [[ $desc == "Netpbm image data, size = 1 x 1, greymap, ASCII text" ]] && ok "$tag: database description" || no "$tag: description '$desc'"
  [[ $bdesc == "Netpbm image data, size = 1 x 1, greymap, ASCII text" ]] && ok "$tag: batch database description" || no "$tag: batch description '$bdesc'"
}

expect_list() {
  local tag=$1
  local out=$work/out-$tag
  local lrc first bytes
  lrc=$(field "$out" list_rc); first=$(field "$out" list_first)
  bytes=$(stat -c %s "$work/list")
  [[ $lrc == 0 && $first == "Set 0:" && $bytes -gt 10000 ]] \
    && ok "$tag: file -l ($bytes bytes)" || no "$tag: file -l rc=$lrc first=$first bytes=$bytes"
}

# The image that only ships /usr/share/misc/magic.mgc: the first path is absent.
if ns share-only --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work/magic.mgc" /usr/share/misc/magic.mgc
then
  expect_mime share-only
  expect_list share-only
fi

# An empty first path must not count as a loaded database either.
if ns empty-first \
    --bind "$work/empty.mgc" /usr/lib/file/magic.mgc \
    --tmpfs /usr/share/misc \
    --bind "$work/magic.mgc" /usr/share/misc/magic.mgc
then
  expect_mime empty-first
fi

# No installed database: curated MIME, and no diagnostic.
plain='PATH=
set -u
c=$(file -b --mime-type source.c); printf "c=%s\n" "$c"
printf "rc=%s\n" "$?"
printf "%s\n" source.c > names
bc=$(file -b --mime-type -f names); printf "bc=%s\n" "$bc"
desc=$(file -b image.pgm); printf "desc=%s\n" "$desc"
'
out=$work/out-none err=$work/err-none
if bwrap --die-with-parent --unshare-user --clearenv \
    --setenv LC_ALL C --setenv HOME /nonexistent \
    --ro-bind / / \
    --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
    --bind "$work" "$work" --chdir "$work" \
    -- "$BX" --noprofile --norc -c "$plain" \
    >"$out" 2>"$err"
then
  [[ ! -s $err ]] && ok "no database: silent" || no "no database: stderr $(tr '\n' ' ' < "$err")"
  # r96-a2-003: the curated text rules name C source without a database too.
  [[ $(field "$out" c) == text/x-c && $(field "$out" rc) == 0 ]] \
    && ok "no database: text/x-c" || no "no database: c=$(field "$out" c) rc=$(field "$out" rc)"
  [[ $(field "$out" bc) == text/x-c ]] \
    && ok "no database: batch text/x-c" || no "no database: batch $(field "$out" bc)"
  [[ $(field "$out" desc) == "Netpbm image data" ]] \
    && ok "no database: curated description" || no "no database: description $(field "$out" desc)"
else
  no "no database: command failed"
  sed -n '1,20p' "$err" "$out"
fi

echo "file-default-magic: $pass passed, $fail failed (private copy of $hostdb, $(stat -c %s "$work/magic.mgc") bytes)"
exit $(( fail > 0 ? 1 : 0 ))
