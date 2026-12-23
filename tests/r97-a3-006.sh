#!/bin/bash
# r97-a3-006: tar names an archive or extract write error as GNU tar 1.35
# does. Creating: "ARCHIVE: Cannot write: REASON" and "Error is not
# recoverable: exiting now" ("-" for stdout), status 2, nothing after it.
# Extracting: "MEMBER: Cannot write: REASON" for each member, then "Exiting
# with failure status due to previous errors", status 2. Expected text is
# GNU tar 1.35's. Also covers pax -w for bashy-box's tar.sh
# (BASHOS_PAX_AS=tar, status 3 for the fatal error), which spun forever
# when a short archive failed to write.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r97-a3-006.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
[[ -w /dev/full ]] || { echo 'SKIP: no /dev/full'; exit 0; }
cd "$d" || exit 1
seq 100000 > s; seq 5 > t
"$bash" --noprofile --norc -c 'enable tar; tar cf a.tar s t' || { echo 'FAIL: fixture'; exit 1; }
# stderr lines joined with '|', then the status; timeout catches a hang (124).
R() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1" 2>&1 >/dev/null | tr '\n' '|'
      echo "rc=${PIPESTATUS[0]}"; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
full='No space left on device'
fatal="Error is not recoverable: exiting now"
closing="Exiting with failure status due to previous errors"

check 'cf - to /dev/full' "tar: -: Cannot write: $full|tar: $fatal|rc=2" "$(R 'tar cf - s >/dev/full')"
check 'cf - of a small file to /dev/full' "tar: -: Cannot write: $full|tar: $fatal|rc=2" "$(R 'tar cf - t >/dev/full')"
check 'cf /dev/full' "tar: /dev/full: Cannot write: $full|tar: $fatal|rc=2" "$(R 'tar cf /dev/full s')"
check 'cvf - stops at the error' "s|tar: -: Cannot write: $full|tar: $fatal|rc=2" "$(R 'tar cvf - s t >/dev/full')"
check 'cf FILE over the file size limit' "tar: big.tar: Cannot write: File too large|tar: $fatal|rc=2" \
  "$(R "trap '' XFSZ; ulimit -f 100; tar cf big.tar s t")"
check 'xOf to /dev/full: each member' "tar: s: Cannot write: $full|tar: t: Cannot write: $full|tar: $closing|rc=2" \
  "$(R 'tar xOf a.tar >/dev/full')"
check 'xOf one member to /dev/full' "tar: t: Cannot write: $full|tar: $closing|rc=2" "$(R 'tar xOf a.tar t >/dev/full')"
mkdir x
check 'xf over the file size limit: one line' "tar: s: Cannot write: File too large|tar: $closing|rc=2" \
  "$(R "cd x && trap '' XFSZ && ulimit -f 100 && tar xf ../a.tar")"
cmp -s x/t t && ok 'xf goes on to the next member' || no 'xf goes on to the next member'
check 'pax -w as tar: small archive to /dev/full' "tar: -: Cannot write: $full|tar: $fatal|rc=3" \
  "$(R 'BASHOS_PAX_AS=tar pax -w -b 10240 -- t >/dev/full')"
check 'pax -w as tar: -f /dev/full' "tar: /dev/full: Cannot write: $full|tar: $fatal|rc=3" \
  "$(R 'BASHOS_PAX_AS=tar pax -w -b 10240 -f /dev/full -- s t')"
check 'pax -w of a small archive to /dev/full ends' 'pax: Failed write to archive volume: 1: No space left on device|rc=1' "$(R 'pax -w -- t >/dev/full')"
# Archives that can be written are the same bytes as before.
"$bash" --noprofile --norc -c 'enable tar pax; tar cf - s t' | cmp -s - a.tar \
  && ok 'cf - output unchanged' || no 'cf - output unchanged'
"$bash" --noprofile --norc -c 'enable pax; BASHOS_PAX_AS=tar pax -w -x gnu -b 10240 -f p.tar -- s t' && cmp -s p.tar a.tar \
  && ok 'pax -w as tar output unchanged' || no 'pax -w as tar output unchanged'
echo "r97-a3-006: $pass passed, $fail failed"
(( fail == 0 ))
