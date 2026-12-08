#!/bin/bash
# tar --anchored applies to the --exclude patterns after it, as in GNU tar
# 1.35: such a pattern matches only from the start of the name, so
# "--anchored --exclude=w" leaves out w/... but keeps z/w/...; --no-anchored
# turns it back off. pax -w takes such a pattern as -o exclude-anchored:=P
# (bashy-box's tar.sh passes it). On create (also -g) and on list.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-anchored.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
mkdir -p w/x z/w/y; echo 1 > w/x/f; echo 2 > z/w/y/g
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1" 2>&1; }
# The members of the archive tar ARGS writes, on one line.
C() { rm -f s.snar; B "tar --sort=name $1 -f - | tar -tf -" | tr '\n' ' '; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
check 'anchored: z/w kept' 'z/ z/w/ z/w/y/ z/w/y/g ' "$(C '--anchored --exclude=w -c w z')"
check 'unanchored (default): z/w excluded too' 'z/ ' "$(C '--exclude=w -c w z')"
check 'anchored path pattern' 'w/ w/x/ z/ z/w/ z/w/y/ z/w/y/g ' "$(C '--anchored --exclude=w/x/f -c w z')"
check '--no-anchored after' 'z/ ' "$(C '--anchored --exclude=q --no-anchored --exclude=w -c w z')"
check 'only later patterns' 'z/ ' "$(C '--exclude=w --anchored -c w z')"
check '-g' 'z/ z/w/ z/w/y/ z/w/y/g ' "$(C '-g s.snar --anchored --exclude=w -c w z')"
B 'tar --sort=name -cf all.tar w z' >/dev/null
check 'list' 'z/ z/w/ z/w/y/ z/w/y/g ' "$(B 'tar --anchored --exclude=w -tf all.tar' | tr '\n' ' ')"
check 'pax -w -o exclude-anchored:=' 'z z/w z/w/y z/w/y/g ' \
  "$(B 'pax -w -o sort:=name -o exclude-anchored:=w w z | pax' | tr '\n' ' ')"
G=$(command -v -p tar)
if [[ -n $G ]] && "$G" --version 2>/dev/null | grep -q 'GNU tar'; then
  check 'members as GNU tar' "$($G --sort=name --anchored --exclude=w -cf - w z | $G -tf - | tr '\n' ' ')" \
    "$(C '--anchored --exclude=w -c w z')"
else
  echo "  (no GNU tar: comparison not run)"
fi
echo "r98-tar-anchored-exclude: $pass passed, $fail failed"
(( fail == 0 ))
