#!/bin/bash
# r98-a6-006: tar --no-wildcards-match-slash applies to --exclude: '*' in
# 'w/*.c' does not match the '/' in w/x/a.c, so that file is archived,
# listed and extracted, as GNU tar 1.35 does. Without the option (or with
# --wildcards-match-slash) the pattern still excludes it. Also covers
# pax -w -o no-wildcards-match-slash, which bashy-box's tar.sh passes.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a6-006.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
mkdir -p w/x; echo 1 > w/a.c; echo 2 > w/x/a.c
# The command's stdout sorted on one line, then its status.
R() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1" 2>&1 | LC_ALL=C sort | tr '\n' ' '
      echo "rc=${PIPESTATUS[0]}"; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }

R 'tar cf all.tar w' >/dev/null
check 'cf --no-wildcards-match-slash --exclude' 'w/ w/x/ w/x/a.c rc=0' \
  "$(R "tar cf v.tar --no-wildcards-match-slash --exclude='w/*.c' w && tar tf v.tar")"
check 'cf --exclude (default matches slash)' 'w/ w/x/ rc=0' \
  "$(R "tar cf v.tar --exclude='w/*.c' w && tar tf v.tar")"
check 'cf --wildcards-match-slash --exclude' 'w/ w/x/ rc=0' \
  "$(R "tar cf v.tar --no-wildcards-match-slash --wildcards-match-slash --exclude='w/*.c' w && tar tf v.tar")"
check 'cf --no-wildcards-match-slash: a match in one component' 'w/ w/x/ w/x/a.c rc=0' \
  "$(R "tar cf v.tar --no-wildcards-match-slash --exclude='w/a*' w && tar tf v.tar")"
check 'tf --no-wildcards-match-slash --exclude' 'w/ w/x/ w/x/a.c rc=0' \
  "$(R "tar tf all.tar --no-wildcards-match-slash --exclude='w/*.c'")"
check 'xf --no-wildcards-match-slash --exclude' './w/x/a.c rc=0' \
  "$(R "mkdir o1 && tar xf all.tar -C o1 --no-wildcards-match-slash --exclude='w/*.c' && cd o1 && find . -type f")"
check 'xf --exclude' 'rc=0' \
  "$(R "mkdir o2 && tar xf all.tar -C o2 --exclude='w/*.c' && cd o2 && find . -type f")"
check 'pax -w -o no-wildcards-match-slash as tar' 'w w/x w/x/a.c rc=0' \
  "$(R "BASHOS_PAX_AS=tar pax -w -o no-wildcards-match-slash -o 'exclude:=w/*.c' -f p.tar w && pax -f p.tar | sed 's,/\$,,'")"
check 'pax -w -o exclude: as tar' 'w w/x rc=0' \
  "$(R "BASHOS_PAX_AS=tar pax -w -o 'exclude:=w/*.c' -f p.tar w && pax -f p.tar | sed 's,/\$,,'")"
echo "r98-a6-006: $pass passed, $fail failed"
(( fail == 0 ))
