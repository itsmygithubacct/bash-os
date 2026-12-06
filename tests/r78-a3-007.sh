#!/bin/bash
# r78-a3-007: a raw stream may use the lzma1 filter. xz --format=raw
# --lzma1=... reaches the zlib builtin as "-r -F lzma1:...", which must
# parse the chain with every filter allowed, not only those of the .xz
# format.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r78-a3-007.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
Z() { "$bash" --noprofile --norc -c 'zlib "$@"' _ "$@"; }

if [[ $("$bash" --noprofile --norc -c 'type -t zlib' 2>/dev/null) != builtin ]]; then
  echo 'SKIP: no zlib builtin'; exit 0
fi
printf 'small\n' > "$d/s"
seq 2000 > "$d/n"

for chain in 'lzma1:preset=0' 'lzma1:preset=6,lc=3,lp=0,pb=2' 'delta:dist=2 lzma1:preset=1'; do
  for f in s n; do
    if Z -e -f xz -0 -r -F "$chain" < "$d/$f" > "$d/$f.raw" 2> "$d/err" &&
       Z -d -f xz -r -F "$chain" < "$d/$f.raw" > "$d/$f.out" 2>> "$d/err" &&
       cmp -s "$d/$f" "$d/$f.out"; then
      ok "raw round trip with $chain ($f)"
    else
      no "raw round trip with $chain ($f): $(head -2 "$d/err")"
    fi
  done
done

# Interoperates with xz(1), when the host has it.
if command -v xz >/dev/null; then
  Z -e -f xz -0 -r -F 'lzma1:preset=0' < "$d/n" > "$d/n.raw"
  if xz --format=raw --lzma1=preset=0 -dc "$d/n.raw" 2>/dev/null | cmp -s - "$d/n"; then
    ok "xz(1) decodes the builtin's raw lzma1 stream"
  else
    no "xz(1) cannot decode the builtin's raw lzma1 stream"
  fi
  xz --format=raw --lzma1=preset=0 -c "$d/n" > "$d/n.xzraw"
  if Z -d -f xz -r -F 'lzma1:preset=0' < "$d/n.xzraw" | cmp -s - "$d/n"; then
    ok "the builtin decodes xz(1)'s raw lzma1 stream"
  else
    no "the builtin cannot decode xz(1)'s raw lzma1 stream"
  fi
fi

# The .xz format still refuses lzma1.
if Z -e -f xz -0 -F 'lzma1:preset=0' < "$d/s" > /dev/null 2> "$d/err"; then
  no ".xz stream with lzma1 accepted"
else
  grep -q 'cannot be used in the .xz format' "$d/err" \
    && ok ".xz stream with lzma1 still refused" \
    || no ".xz lzma1 refusal message: $(head -1 "$d/err")"
fi

# Raw lzma2 is unchanged.
if Z -e -f xz -0 -r -F 'lzma2:preset=0' < "$d/n" | Z -d -f xz -r -F 'lzma2:preset=0' | cmp -s - "$d/n"; then
  ok "raw lzma2 round trip"
else
  no "raw lzma2 round trip"
fi

echo "r78-a3-007: $pass passed, $fail failed"
(( fail == 0 ))
