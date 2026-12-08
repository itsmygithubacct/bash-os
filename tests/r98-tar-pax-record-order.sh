#!/bin/bash
# tar --format=posix writes a member's extended records in GNU tar 1.35's
# order: linkpath, path, uid, gid, size, mtime, atime, ctime, uname, gname,
# then ACL and xattr records; a uid or gid over 7 octal digits is 0 in the
# header. A hard link member carries no ACL or xattr
# records. (Before: path before linkpath, uname/gname before the times,
# xattrs on hard links.) Expected key orders are GNU tar 1.35's.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC0
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-order.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar pax' >/dev/null 2>&1; then
  echo 'SKIP: no tar and pax builtins'; exit 0
fi
command -v python3 >/dev/null || { echo 'SKIP: no python3'; exit 0; }
cd "$d" || exit 1
B() { timeout -k 2 20 "$bash" --noprofile --norc -c "enable tar pax; $1"; }
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
# The record keys of each 'x' header of ARCHIVE: "key,key|key,...".
xkeys() {
  python3 - "$1" <<'PY'
import sys
d = open(sys.argv[1], 'rb').read(); o = 0; out = []
while o + 512 <= len(d) and d[o:o+512] != bytes(512):
    h = d[o:o+512]; size = int(h[124:136].split(b'\0')[0] or b'0', 8)
    if h[156:157] == b'x':
        b = d[o+512:o+512+size]; keys = []; p = 0
        while p < len(b):
            n = int(b[p:b.index(b' ', p)]); rec = b[p:p+n]
            keys.append(rec[rec.index(b' ')+1:rec.index(b'=')].decode()); p += n
        out.append(','.join(keys))
    o += 512 + (size + 511) // 512 * 512
print('|'.join(out))
PY
}
L=$(printf 'n%.0s' {1..110}) T=$(printf 't%.0s' {1..120}) U=$(printf 'u%.0s' {1..40})
mkdir d; ln -s "$T" "d/$L"; echo x > "d/f$L"; ln "d/f$L" d/h
touch -h -d @1700000000.5 "d/$L" "d/f$L" d
O="--format=posix --sort=name --owner=$U:3000000 --group=$U:3000001 --pax-option=delete=atime,delete=ctime"
B "tar $O -cf a.tar d"
check 'records in GNU order' \
  'uid,gid,mtime,uname,gname|path,uid,gid,mtime,uname,gname|linkpath,uid,gid,mtime,uname,gname|linkpath,path,uid,gid,mtime,uname,gname' \
  "$(xkeys a.tar)"
B "tar ${O% --pax-option=*} -cf b.tar d/f$L"
check 'atime and ctime after mtime, before uname' 'path,uid,gid,mtime,atime,ctime,uname,gname' "$(xkeys b.tar)"
if python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.k", b"v")' "d/f$L" 2>/dev/null; then
  B "tar --format=posix --sort=name --mtime=@1700000000 --pax-option=delete=atime,delete=ctime --xattrs -cf c.tar d/f$L d/h"
  check 'xattr records last; none on the hard link' 'path,SCHILY.xattr.user.k|linkpath' "$(xkeys c.tar)"
else
  echo "  (no user xattrs here: xattr check not run)"
fi
G=$(command -v -p tar)
if [[ -n $G ]] && "$G" --version 2>/dev/null | grep -q 'GNU tar'; then
  $G $O -cf gnu.tar d && cmp -s gnu.tar a.tar && ok 'bytes as GNU tar' || no 'bytes as GNU tar'
else
  echo "  (no GNU tar: byte comparison not run)"
fi
echo "r98-tar-pax-record-order: $pass passed, $fail failed"
(( fail == 0 ))
