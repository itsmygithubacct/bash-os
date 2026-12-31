#!/bin/bash
# SPDX-License-Identifier: MIT
# What could not be written, because the disk is full, is an error: by its
# message, and by the status that Debian's program has. What Debian's program
# leaves undone then is left undone.
#
# usage: lost-output.sh BASH
shell=$(realpath "$1")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1
export LC_ALL=C HOME=$d SHELL=$shell
passed=0 failed=0
# try STATUS MESSAGE COMMAND: MESSAGE is a pattern for standard error, '' for none
try() {
  local said status
  said=$(timeout -k 2 30 "$shell" --norc -c "$3" 2>&1 >/dev/null </dev/null)
  status=$?
  if [[ $status == "$1" && $said == $2 ]]; then ((passed += 1))
  else
    echo "FAIL $3: status $status, expected $1; it said: ${said:0:300}"
    ((failed += 1))
  fi
}
full='No space left on device'
lost="script: write failed: /dev/full: $full"
seq 30000 >long

for how in -qc -fqc; do
  try 0 "$lost" "script $how 'echo a' /dev/full"
  try 0 "$lost" "script $how 'cat long' /dev/full"
  try 0 "$lost" "script $how 'echo a; sleep .1; echo b' -T /dev/full -O kept"
  [[ $(<kept) == *a*b* ]] || { echo 'FAIL script: the recording beside a lost timing file'; ((failed += 1)); }
done
try 7 "$lost" 'script -qec "cat long; exit 7" /dev/full'
for how in '' -f; do
  try 1 "$lost" "script record $how -Q -c 'cat long' -O /dev/full"
  try 1 "$lost" "script record $how -Q -c 'echo a' -O kept -T /dev/full"
done
try 0 '' 'script -qc "cat long" kept'
[[ $(grep -c '^[0-9]' kept) == 30000 ]] || { echo 'FAIL script: a recording on a disk with room'; ((failed += 1)); }

for report in 'iostat -c' 'iostat -c -o JSON' mpstat 'pidstat -p SELF' 'pidstat -e false' 'sar 0' cifsiostat; do
  try 6 "*stdout: $full" "$report >/dev/full"
  try 6 "*stdout: Bad file descriptor" "$report >&-"
done
for quiet in 'iostat -V' 'mpstat -V' 'pidstat -V' 'sar -V' 'cifsiostat -V' 'tapestat -V' 'iostat -c' mpstat cifsiostat; do
  [[ $quiet == *-V ]] && quiet+=' >/dev/full'
  try 0 '' "$quiet"
done

for how in -v -n; do
  rm -f one two
  : >one
  try 1 "Unable to flush stdout: $full" "rename $how s/one/two/ one >/dev/full"
  [[ $how == -n && -e one || $how == -v && -e two ]] || { echo "FAIL rename $how: the file"; ((failed += 1)); }
done
try 0 '' 'rename s/one/three/ one >/dev/full'
try 1 '*arping: write error*' 'arping -V >/dev/full'
try 1 '*mkfs: write error*' 'mkfs -V >/dev/full'

# same FILE TEXT WHAT: what was not to change
same() { [[ $(<"$1") == "$2" ]] || { echo "FAIL $3: $1 has changed"; ((failed += 1)); }; }

printf 'a b:\n\t@echo $@\nnone:\n\t@:\n' >Makefile
for how in -O -Otarget -Oline -Orecurse; do
  try 1 "fwrite(): $full"$'\n''make: write error: stdout' "make $how -j2 a >/dev/full"
done
try 1 'make: write error: stdout' 'make -n >/dev/full'
try 1 '*nosuch*make: write error: stdout' 'make -C nosuch >/dev/full'
try 2 '*Bad file descriptor*Error 1*' 'make a >&-'
try 2 '*Bad file descriptor*Error 1*' 'make -O -j2 a b >&-'
try 0 '' 'make -n >&-; make none >&-; make none >/dev/full'

for how in '--minversion 1' --number-of-cores --number-of-threads --version --help; do
  try 1 "Unable to flush stdout: $full" "parallel $how >/dev/full"
  try 1 'Unable to flush stdout: Bad file descriptor' "parallel $how >&-"
done
try 255 "Unable to flush stdout: $full" 'parallel --minversion 99999999 >/dev/full'
: >$'new\nline'; : >'back\slash'; : >plain
try 1 "Unable to flush stdout: $full" 'shasum new* >/dev/full'
try 1 "Unable to flush stdout: $full" 'shasum --tag back* >/dev/full'
try 0 '' 'shasum plain >/dev/full; parallel echo ::: a >/dev/full'     # as Perl's

# The same when another command starts them.
try 125 "nice: write error: $full" 'env nice >/dev/full'
try 1 "id: write error: $full" 'timeout 9 id >/dev/full'
try 1 "free: write error*" 'env free >/dev/full'
try 1 "pgrep: write error: $full" 'pgrep -c . >/dev/full'

try 3 "getopt: write error: $full" 'getopt -o a -- -a >/dev/full'
try 3 "*invalid option*getopt: write error: $full" 'getopt -o a -- -b >/dev/full'
try 0 '' 'getopt -o a -- -a >&-'
try 32 '' 'mountpoint . >&-'
try 1 "mountpoint: write error: $full" 'mountpoint . >/dev/full'
try 32 '' 'mountpoint -q . >/dev/full'
try 1 "sysctl: unrecognized option '--bogus'"$'\n'"sysctl: write error: $full" 'sysctl --bogus >/dev/full'
try 1 "findmnt: write error: $full" 'findmnt -V >/dev/full'
try 1 "namei: write error: $full" 'namei / >/dev/full'
try 1 "su: write error: $full" 'su --version >/dev/full'
try 4 "blkid: write error: $full" 'blkid -V >/dev/full'
truncate -s 2M disk
try 1 "*can't open*mkfs.minix: write error: $full" 'mkfs.minix -l nosuch disk >/dev/full'
for name in vt zlib binhex bashproctitle bashtermraw; do
  try 1 "*$name: write error: $full" "$name --help >/dev/full"
done

seq 3 >x; printf '2c2\n< 2\n---\n> two\n' >p
unsaid="patch: \*\*\*\* write error : $full"$'\n''patch: write error'
try 2 "$unsaid" 'patch x p >/dev/full'
try 2 "$unsaid" 'patch --dry-run x p >/dev/full'
try 2 "patch: write error: $full" 'patch -v >/dev/full'
same x "$(seq 3)" 'patch without its messages'
seq 7 9 >y
try 2 "patch: \*\*\*\* write error : Bad file descriptor"$'\n''patch: write error' 'patch -s y p >&-'
[[ ! -e y.rej ]] || { echo 'FAIL patch without its messages: y.rej'; ((failed += 1)); }
try 0 '' 'patch -s x p >/dev/full'
same x $'1\ntwo\n3' 'patch that is quiet'

mkdir -p r/etc r/usr/share/debianutils/shells.d r/var/lib r/usr/bin
echo '# shells' >r/etc/shells; echo /usr/bin/zz >r/usr/share/debianutils/shells.d/zz
try 1 "update-shells: write error: $full" 'update-shells --verbose --root r >/dev/full'
same r/etc/shells '# shells' 'update-shells without its messages'
try 0 '' 'update-shells --root r >/dev/full'

"$shell" --norc -c 'zip -q a.zip x p; zstd -q x p'
try 4 "sed: couldn't flush stdout: $full"$'\n'"sed: couldn't flush stdout: $full" 'zipgrep o a.zip >/dev/full'
try 1 '*write error*write error*' 'zipgrep -l o a.zip >/dev/full'
try 1 '' 'zipgrep nosuch a.zip >/dev/full'
try 72 "zstd: error 72 : Write error : $full : cannot properly close output file " 'zstd -dc x.zst p.zst >/dev/full'
try 72 "*nosuch*zstd: error 72 : Write error : $full*" 'zstd -dc nosuch x.zst >/dev/full'
try 29 "zstd: error 29 : Write error ($full) : cannot properly close /\*stdout\*\\\\ " 'zstd -c x p >/dev/full'
try 1 "zstd: /\*stdout\*\\\\: $full " 'zstd -dc x.zst >/dev/full'

export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.com GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.com
"$shell" --norc -c 'git init -q -b main g; cd g; for i in 1 2 3 4; do echo $i >f$i; git add f$i; git commit -qm c$i
  ((i > 1)) || git branch old; done; git switch -q old; echo old >o; git add o; git commit -qm o'
gone="fatal: write failure on 'stdout': $full"
try 255 'error: Could not stat nosuch: No such file or directory' 'cd g; git merge-file -p f1 nosuch f2 >/dev/full'
try 255 "error: Could not close x: $full" 'git merge-file -p x long p >/dev/full'
try 128 "$gone" 'cd g; git diff-tree --quiet main >/dev/full'
try 128 "fatal: write failure on 'ignore to stdout': $full" 'cd g; git check-ignore -vn f1 >/dev/full'
try 128 "fatal: write failure on 'check-ignore to stdout': $full" 'cd g; echo f1 | git check-ignore -vn --stdin >/dev/full'
try 128 "*Switched to*fatal: write failure on standard output: $full" 'cd g; git branch -q --set-upstream-to=main; git switch -q main; git switch old >/dev/full'
try 128 "$gone" 'cd g; git cherry-pick main~3..main >/dev/full'
try 0 $'c2\no\nc1' 'cd g; git log --format=%s >&2'
try 0 $'c4\nc3\nc2\no\nc1' 'cd g; git cherry-pick --continue >/dev/null; git log --format=%s >&2'
try 128 "*fatal: write failure on standard output: $full" 'cd g; git worktree add ../w >/dev/full'
[[ ! -e w ]] || { echo 'FAIL git worktree add: the folder stays'; ((failed += 1)); }

echo "lost-output: $passed passed, $failed failed"
exit $((failed > 0))
