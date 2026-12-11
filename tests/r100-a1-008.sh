#!/bin/bash
# r100-a1-008: crontab of a missing file exits 1 with the file's own
# "No such file or directory" text and does not change the crontab.
# Only a private BASHCRON_SPOOL_DIR is used.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c '[[ $(type -t crontab) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no crontab builtin'; exit 0
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a1-008.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
export BASHCRON_SPOOL_DIR=$d/spool
user=$("$bash" --noprofile --norc -c 'id -un' 2>/dev/null) || user=$(id -un)
tab=$BASHCRON_SPOOL_DIR/tabs/$user
printf '0 1 * * * true\n' > "$d/tab"
"$bash" --noprofile --norc -c 'crontab "$1"' _ "$d/tab" >"$d/io" 2>"$d/ie" || {
  echo "FAIL: cannot install a private table ($(tr '\n' ' ' <"$d/ie"))"
  exit 1
}
cp "$tab" "$d/before"
miss=/no/such/r100-a1-008.cron
set +e
"$bash" --noprofile --norc -c 'crontab "$1"' _ "$miss" >"$d/o" 2>"$d/e"
rc=$?
set -e
msg=$(tr '\n' ' ' <"$d/e" | sed 's/  */ /g; s/ *$//')
[[ $rc == 1 && ! -s $d/o && $msg == "$miss: No such file or directory" ]] \
  && ok 'missing file error' \
  || no "rc=$rc stdout=$(printf %q "$(cat "$d/o")") stderr=$(printf %q "$msg")"
if cmp -s "$tab" "$d/before"; then ok 'crontab unchanged'
else no 'crontab changed'; fi
echo "r100-a1-008: $pass passed, $fail failed"
(( fail == 0 ))
