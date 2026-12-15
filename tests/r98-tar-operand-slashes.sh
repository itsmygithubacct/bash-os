#!/bin/bash
# tar drops an operand's trailing slashes before it looks the file up and
# names it, as GNU tar 1.35 does: "z//" is stored as z/ with members z/a/
# (not z//, z//a/), "z/a/f/" names the file z/a/f, "//" with -P is /, and a
# missing "nosuch//" is reported as "nosuch". Slashes inside a name stay
# (".//z//a"). Both the tar builtin and pax -w as tar (BASHOS_PAX_AS=tar,
# bashy-box's tar.sh) do this. Expected output is GNU tar 1.35's.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-slashes.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
cd "$d" || exit 1
mkdir -p z/a; echo 1 > z/a/f; ln -s f z/a/s
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1" 2>&1; echo "rc=$?"; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
names() { B "tar -tf $1" | grep -v '^rc=' | tr '\n' ' '; }

for f in gnu posix ustar; do
  check "$f z// -cv" $'z/\nz/a/\nz/a/f\nz/a/s\nrc=0' "$(B "tar --format=$f --sort=name -cvf a.tar z//")"
  check "$f z// members" 'z/ z/a/ z/a/f z/a/s ' "$(names a.tar)"
  B "tar --format=$f --sort=name -cf b.tar z/a//" >/dev/null
  check "$f z/a// members" 'z/a/ z/a/f z/a/s ' "$(names b.tar)"
  B "tar --format=$f --sort=name -cf c.tar .//z//a//" >/dev/null
  check "$f .//z//a// members" './/z//a/ .//z//a/f .//z//a/s ' "$(names c.tar)"
done
check 'file operand with a slash' $'z/a/f\nrc=0' "$(B 'tar -cvf d.tar z/a/f/')"
check 'symlink operand with slashes is the link' $'z/a/s\nrc=0' "$(B 'tar -cvf e.tar z/a/s//')"
check 'missing operand named without its slashes' \
  $'tar: nosuch: Cannot stat: No such file or directory\ntar: Exiting with failure status due to previous errors\nrc=2' \
  "$(B 'tar -cf f.tar nosuch//')"
B 'tar -P --no-recursion -cf g.tar //' >/dev/null
check '-P // is /' '/ ' "$(B 'tar -tPf g.tar' | grep -v '^rc=' | tr '\n' ' ')"
B 'BASHOS_PAX_AS=tar pax -w -o sort:=name -f h.tar z//' >/dev/null
check 'pax -w as tar: z// members' 'z/ z/a/ z/a/f z/a/s ' "$(names h.tar)"
check 'pax -w as tar: missing operand' $'tar: nosuch: Cannot stat: No such file or directory\nrc=1' \
  "$(B 'BASHOS_PAX_AS=tar pax -w -f i.tar nosuch//')"

G=$(command -v -p tar)
if [[ -n $G ]] && "$G" --version 2>/dev/null | grep -q 'GNU tar'; then
  mkdir -p y/b; echo 2 > y/b/g
  touch -h -d @1700000000 z/a/s z/a/f z/a z y/b/g y/b y
  R='--sort=name --mtime=@1700000000 --owner=0 --group=0 --numeric-owner'
  for f in gnu posix ustar; do
    X=$R; [[ $f == posix ]] && X="$R --pax-option=delete=atime,delete=ctime"
    $G --format=$f $X -cf gnu.tar z// .//y//b// && B "tar --format=$f $X -cf ours.tar z// .//y//b//" >/dev/null
    cmp -s gnu.tar ours.tar && ok "$f bytes as GNU tar" || no "$f bytes as GNU tar"
  done
else
  echo "  (no GNU tar: byte comparison not run)"
fi
echo "r98-tar-operand-slashes: $pass passed, $fail failed"
(( fail == 0 ))
