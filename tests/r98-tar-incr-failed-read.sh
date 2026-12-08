#!/bin/bash
# What tar cannot read, as GNU tar 1.35 handles it, on the -g/-G/-N paths
# too: an unreadable directory or file is reported ("Cannot open") and left
# out, and the dump goes on (the -g walk used to stop at the first one);
# --ignore-failed-read makes that a warning with status 0, and
# --warning=no-failed-read (now a tar builtin option) silences the
# warning. A directory that cannot be read is not archived at all, not
# even its header or -v line. Expected output is GNU tar 1.35's.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
if [[ $(id -u) == 0 ]]; then echo 'SKIP: root reads unreadable files'; exit 0; fi
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-incr-fr.XXXXXX") || exit 1
trap 'chmod -R u+rwx "$d"; rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
mkdir -p z/u z/v; echo 1 > z/f; echo 2 > z/nr; chmod 000 z/nr z/u
# OUTPUT, "rc=N", then the members on one line.
T() {
  rm -f s.snar o.tar
  timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; tar --sort=name $1" 2>&1 | grep -v 'Treating date'
  echo "rc=${PIPESTATUS[0]}"
  [[ -f o.tar ]] && "$bash" --noprofile --norc -c 'enable tar; tar -tf o.tar' | tr '\n' ' '
}
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
W='tar: z/u: Warning: Cannot open: Permission denied
tar: z/nr: Warning: Cannot open: Permission denied'
check '-g --ignore-failed-read' "$W"$'\nrc=0\nz/ z/v/ z/f ' "$(T '-g s.snar --ignore-failed-read -cf o.tar z')"
check '-g: errors, the dump goes on' $'tar: z/u: Cannot open: Permission denied\ntar: z/nr: Cannot open: Permission denied\ntar: Exiting with failure status due to previous errors\nrc=2\nz/ z/v/ z/f ' \
  "$(T '-g s.snar -cf o.tar z')"
check '-g --warning=no-failed-read' $'rc=0\nz/ z/v/ z/f ' "$(T '-g s.snar --ignore-failed-read --warning=no-failed-read -cf o.tar z')"
check '-G --warning=no-failed-read' $'rc=0\nz/ z/v/ z/f ' "$(T '-G --ignore-failed-read --warning=no-failed-read -cf o.tar z')"
check '-N --warning=no-failed-read' $'rc=0\nz/ z/f z/v/ ' "$(T '-N @0 --ignore-failed-read --warning=no-failed-read -cf o.tar z')"
check '--warning=none then failed-read' "$W"$'\nrc=0\nz/ z/v/ z/f ' \
  "$(T '-g s.snar --ignore-failed-read --warning=none --warning=failed-read -cf o.tar z')"
check '-cv: no member or line for an unreadable directory' \
  $'z/\nz/f\ntar: z/nr: Cannot open: Permission denied\ntar: z/u: Cannot open: Permission denied\nz/v/\ntar: Exiting with failure status due to previous errors\nrc=2\nz/ z/f z/v/ ' \
  "$(T '-cvf o.tar z')"
check '--no-recursion: unreadable directory not archived' \
  $'tar: z/u: Cannot open: Permission denied\ntar: Exiting with failure status due to previous errors\nrc=2' "$(T '--no-recursion -cf o.tar z/u')"
check '-g operand directory unreadable: reported twice, as GNU' \
  $'tar: z/u: Warning: Cannot open: Permission denied\ntar: z/u: Warning: Cannot open: Permission denied\nrc=0' \
  "$(T '-g s.snar --ignore-failed-read -cf o.tar z/u')"
err=$(timeout -k 2 20 "$bash" --noprofile --norc -c 'enable tar; tar --warning=bogus -cf /dev/null z' 2>&1); rc=$?
check 'invalid --warning keyword' $'tar: invalid argument \'bogus\' for \'--warning\'\nValid arguments are:\n  - \'all\'|29|rc=2' \
  "$(head -3 <<<"$err")|$(wc -l <<<"$err")|rc=$rc"
echo "r98-tar-incr-failed-read: $pass passed, $fail failed"
(( fail == 0 ))
