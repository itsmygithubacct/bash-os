#!/bin/bash
# pax -o with a keyword it does not know names every keyword it takes,
# including no-wildcards-match-slash and no-failed-read-warning (the
# message used to list 11 of them). Each listed keyword is accepted.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-pax-o.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable pax' >/dev/null 2>&1; then
  echo 'SKIP: no pax builtin'; exit 0
fi
cd "$d" || exit 1
: > map; echo x > f
P() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable pax; pax $1" 2>&1; }
msg=$(P '-w -o bogus -f a.pax f'); rc=$?
[[ $rc != 0 && $msg == 'pax: -o requires '* ]] && ok 'unknown keyword is an error' || no "unknown keyword: rc=$rc [$msg]"
for kv in mtime:=0 uid:=0 gid:=0 uname:=x gname:=x pax-option:=delete=atime owner-map:=map group-map:=map \
          numeric-owner write_opt=nodir write_opt=dir xattrs clamp-mtime exclude:=y exclude-anchored:=y exclude-ignore:=.i \
          exclude-tag-all:=.t sort:=name sort:=none transform:=s/a/b/ hard-dereference strip-slash sparse \
          acls no-wildcards-match-slash ignore-failed-read no-failed-read-warning; do
  k=${kv%%[:=]*}
  [[ $msg == *"$k"* ]] || no "message names $k"
  out=$(P "-w -o $kv -f a.pax f"); [[ $? == 0 ]] || no "-o $kv accepted: [$out]"
done
(( fail == 0 )) && ok 'every keyword named and accepted'
echo "r98-pax-o-usage: $pass passed, $fail failed"
(( fail == 0 ))
