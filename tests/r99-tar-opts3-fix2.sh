#!/bin/bash
# r99 tar-opts3 follow-ups:
# - shell-escape and shell-escape-always write a control byte as
#   '$'\ooo'' (9 bytes); names made of them overran tar_quote_shell's
#   buffer (sized 7 per byte). Run under an ASan build, this fails with a
#   heap-buffer-overflow report on the old code.
# - A pax size/uid/gid record that is not plain decimal digits in range is
#   reported and ignored, as GNU tar 1.35 does ("Malformed extended header:
#   invalid size=12abc", "Extended header size=-1 is out of range ..."),
#   with the closing line and status 2; the member keeps its header's size.
# - tar -tv with a quoting style that adds quotes shows a directory as
#   "d/", not "d/"/ (the trailing '/' test was on the quoted name).
# The archives are built with python3's tarfile in a private directory.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d "${TMPDIR:-/tmp}/r99-tar-opts3-fix2.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar' >/dev/null 2>&1; then
  echo 'SKIP: no tar builtin'; exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo 'SKIP: no python3 to build the test archives'; exit 0
fi
cd "$d" || exit 1
umask 022
export LC_ALL=C TZ=UTC0
check() { [[ $3 == "$2" ]] && ok "$1" || no "$1: got [$3] want [$2]"; }
T() { timeout -k 2 30 "$bash" --noprofile --norc -c 'enable tar; tar "$@"' tar "$@"; }

mkdir py
cat > py/mk.py <<'EOF'
import io, sys, tarfile
out, kind = sys.argv[1], sys.argv[2]
def reg(t, name, data=b'', pax=None):
    ti = tarfile.TarInfo(name); ti.size = len(data); ti.mtime = 0; ti.mode = 0o644
    if pax: ti.pax_headers = pax
    t.addfile(ti, io.BytesIO(data))
with tarfile.open(out, 'w', format=tarfile.PAX_FORMAT) as t:
    if kind == 'ctl':
        for n in ['\x01' * 200, '\x1b\x7f' * 100 + 'z', "a'\x02" * 60, '\x01\n\t' * 70]:
            reg(t, n)
        ti = tarfile.TarInfo('\x03' * 50); ti.type = tarfile.SYMTYPE; ti.linkname = '\x04' * 300; ti.mtime = 0
        t.addfile(ti)
    elif kind == 'mid':
        reg(t, 'a\x01b'); reg(t, 'x\ny')
    else:
        key, val = kind.split('=', 1)
        reg(t, 'a', b'hi\n', {key: val})
        reg(t, 'b', b'yo\n')
EOF
mk() { python3 -I py/mk.py "$@"; }

# 1. shell-escape with control bytes in names (ASan: no heap overflow).
mk ctl.tar ctl
for s in shell-escape shell-escape-always shell shell-always; do
  for o in -tf -tvf; do
    T --quoting-style=$s $o ctl.tar > out 2> err; rc=$?
    # One line a member under the -escape styles (shell styles keep newlines).
    lines=$(wc -l < out); [[ $s == *escape* ]] || lines=5
    if (( rc == 0 )) && ! grep -q 'Sanitizer\|runtime error' err && (( lines == 5 )); then
      ok "$s $o: control-byte names"
    else
      no "$s $o: rc $rc, $(wc -l < out) lines, $(head -c 300 err)"
    fi
  done
done
check 'shell-escape of a control byte in a name, as GNU' "'a'\$'\\001''b'|'x'\$'\\n''y'|" \
  "$(mk mid.tar mid && T --quoting-style=shell-escape -tf mid.tar 2>&1 | tr '\n' '|')"

# 2. pax size/uid/gid records: only digits pass, as in GNU tar.
for kv in size=12abc 'size=1+1' 'size= 3' size= size=-1 size=9223372036854775808 uid=12abc gid=-1; do
  mk p.tar "$kv"
  T -tf p.tar > out 2> err; rc=$?
  case $kv in
    size=-1|size=9223372036854775808) want="tar: Extended header $kv is out of range 0..9223372036854775807" ;;
    gid=-1) want="tar: Extended header $kv is out of range 0..4294967295" ;;
    *) want="tar: Malformed extended header: invalid $kv" ;;
  esac
  check "pax $kv: reported and ignored" "a|b| // $want|tar: Exiting with failure status due to previous errors| // 2" \
    "$(tr '\n' '|' < out) // $(tr '\n' '|' < err) // $rc"
done
mk p.tar size=03
T -tf p.tar > out 2> err; rc=$?
check 'pax size=03: a plain decimal size' 'a|b| //  // 0' "$(tr '\n' '|' < out) // $(tr '\n' '|' < err) // $rc"
mk p.tar 'size=12abc'
mkdir x
(cd x && T -xf ../p.tar 2> ../err; echo "$?" > ../rc)
check 'pax size=12abc: extract keeps the header size' \
  'hi|yo| // tar: Malformed extended header: invalid size=12abc|tar: Exiting with failure status due to previous errors| // 2' \
  "$(cat x/a x/b | tr '\n' '|') // $(tr '\n' '|' < err) // $(cat rc)"

# 3. -tv: a directory's '/' once, inside the quotes.
mkdir e
T -cf e.tar e
check '-tv c style: "e/"' '"e/"' "$(T --quoting-style=c -tvf e.tar | sed 's/.* //')"
check '-tv shell-always: '"'e/'" "'e/'" "$(T --quoting-style=shell-always -tvf e.tar | sed 's/.* //')"
check '-cvv c style: "e/"' '"e/"' "$(T --quoting-style=c -cvvf e2.tar e | sed 's/.* //')"

echo "r99-tar-opts3-fix2: $pass passed, $fail failed"
(( fail == 0 ))
