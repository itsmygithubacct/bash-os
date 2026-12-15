#!/usr/bin/env bash
# r92-a2-011: lesspipe lists ar archives with `ar tv`, and its .deb preview
# reads members with `ar p`. The ar builtin's tv lines must match binutils
# byte for byte (mode with s/S/t/T, uid/gid, %6 size, local date) and
# p must write member contents unchanged.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r92-a2-011.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t ar) == builtin ]]'; then
  echo 'SKIP: no ar builtin'; exit 0
fi
A() { "$bash" --noprofile --norc -c 'cd "$1" || exit 1; shift; PATH=; ar "$@"' _ "$d" "$@"; }

# member NAME DATA MTIME MODE UID GID: one ar member with a fixed header.
member() {
  printf '%-16s%-12s%-6s%-6s%-8s%-10s`\n' "$1/" "$3" "$5" "$6" "$4" "${#2}"
  printf '%s' "$2"
  (( ${#2} % 2 )) && printf '\n'
  return 0
}
big=$(printf 'line %05d\n' $(seq 1 1000))
{
  printf '!<arch>\n'
  member m1.o $'m1\n' 0 100644 0 0
  member m2.o $'m22\n' 1796664480 100755 1000 1000
  member big.o "$big" 1700000000 104755 12345 65534
  member x.o $'xx\n' 1600000000 102640 7 8
  member y.o $'yyyy\n' 1500000000 101777 0 0
} >"$d/h.a"

want='rw-r--r-- 0/0      3 Jan  1 00:00 1970 m1.o
rwxr-xr-x 1000/1000      4 Dec  7 17:28 2026 m2.o
rwsr-xr-x 12345/65534  10999 Nov 14 22:13 2023 big.o
rw-r-S--- 7/8      3 Sep 13 12:26 2020 x.o
rwxrwxrwt 0/0      5 Jul 14 02:40 2017 y.o'
out=$(TZ=UTC A tv h.a 2>&1); rc=$?
[[ $rc == 0 && $out == "$want" ]] && ok 'ar tv prints the binutils verbose line' \
  || { no "ar tv rc=$rc"; printf '    out [%s]\n' "$out"; }
out=$(TZ=UTC A tv h.a x.o 2>&1)
[[ $out == 'rw-r-S--- 7/8      3 Sep 13 12:26 2020 x.o' ]] && ok 'ar tv with a member name lists only that member' \
  || no "ar tv h.a x.o -> [$out]"
out=$(TZ=Asia/Kolkata A tv h.a m1.o 2>&1)
[[ $out == 'rw-r--r-- 0/0      3 Jan  1 05:30 1970 m1.o' ]] && ok 'ar tv shows the date in local time' \
  || no "TZ=Asia/Kolkata ar tv -> [$out]"
A p h.a big.o >"$d/big.out" 2>&1
printf '%s' "$big" | cmp -s - "$d/big.out" && ok 'ar p writes an odd-sized member unchanged' || no 'ar p big.o differs'
A p h.a >"$d/all.out" 2>&1
printf 'm1\nm22\n%sxx\nyyyy\n' "$big" | cmp -s - "$d/all.out" && ok 'ar p without names writes every member in order' \
  || no 'ar p h.a differs'

if [[ -x /usr/bin/ar ]]; then
  for tz in UTC America/New_York; do
    if [[ "$(TZ=$tz A tv h.a 2>&1)" == "$(TZ=$tz /usr/bin/ar tv "$d/h.a" 2>&1)" ]]; then
      ok "ar tv equals binutils ar tv (TZ=$tz)"
    else
      no "ar tv differs from binutils (TZ=$tz)"
    fi
  done
  (cd "$d" && printf 'a\n' >a.o && printf 'bb\n' >b.o && printf 'c\n' >averyveryverylongmembername.o \
    && /usr/bin/ar rcU gu.a a.o b.o averyveryverylongmembername.o 2>/dev/null)
  [[ "$(A tv gu.a 2>&1)" == "$(/usr/bin/ar tv "$d/gu.a" 2>&1)" ]] \
    && ok 'ar tv equals binutils on a -U archive with a long name' || no 'ar tv differs on gu.a'
  A p gu.a | cmp -s - <(/usr/bin/ar p "$d/gu.a") && ok 'ar p equals binutils ar p' || no 'ar p differs on gu.a'
else
  echo '  SKIP  binutils ar not installed (4 comparisons)'
fi

echo "r92-a2-011: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
