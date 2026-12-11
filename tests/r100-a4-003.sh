#!/bin/bash
# r100-a4-003: a pax extended header whose size record is the text -0 is a
# bad header after that member. tar -t prints "Skipping to next header",
# lists the member, and exits 2. A member after the bad block is listed.
# One notice covers a run of bad blocks, including across an -i zero gap.
set -u
bash=$(readlink -f "${1:?built bash}")
d=$(mktemp -d "${TMPDIR:-/tmp}/r100-a4-003.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable tar' >/dev/null 2>&1; then
  echo 'SKIP: no tar builtin'; exit 0
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo 'SKIP: no python3 to build the test archive'; exit 0
fi
cd "$d" || exit 1
export LC_ALL=C
python3 - << 'PY'
def header(name, size, typeflag):
    h = bytearray(512)
    nb = name.encode()
    h[0:len(nb)] = nb
    h[100:108] = b"0000644\0"
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    h[124:136] = f"{size:011o}\0".encode()
    h[136:148] = b"00000000000\0"
    h[156:157] = typeflag
    h[257:265] = b"ustar\00000"
    h[148:156] = b"        "
    s = sum(h)
    h[148:156] = f"{s:06o}\0 ".encode()
    return bytes(h)

def record(k, v):
    n = 0
    while True:
        rec = f"{n} {k}={v}\n"
        if len(rec.encode()) == n:
            return rec.encode()
        n = len(rec.encode())

def member(name, data):
    data = data.encode()
    pad = (512 - (len(data) % 512)) % 512
    return header(name, len(data), b"0") + data + b"\0" * pad

data = record("size", "-0") + record("path", "keep")
pad = (512 - (len(data) % 512)) % 512
payload = b"hi\n"
ppad = (512 - (len(payload) % 512)) % 512
body = header("././@PaxHeader", len(data), b"x") + data + b"\0" * pad
body += header("keep", len(payload), b"0") + payload + b"\0" * ppad
open("bad.tar", "wb").write(body + b"\0" * 1024)
open("after.tar", "wb").write(body + member("after", "zz\n") + b"\0" * 1024)
g = b"GARBAGE-BLOCK" + b"\0" * (512 - len(b"GARBAGE-BLOCK"))
g2 = b"MORE-GARBAGE!!" + b"\0" * (512 - len(b"MORE-GARBAGE!!"))
open("mid.tar", "wb").write(member("first", "a\n") + g + g2 + member("later", "b\n") + b"\0" * 1024)
open("gap.tar", "wb").write(member("first", "a\n") + g + b"\0" * 1024 + g + member("later", "b\n") + b"\0" * 1024)
PY
T() { "$bash" --noprofile --norc -c 'enable tar; tar "$@"' tar "$@"; }
err_want=$'tar: Skipping to next header\ntar: Exiting with failure status due to previous errors'
check() {
  local name=$1 out_want=$2
  shift 2
  T "$@" > out 2> err
  local rc=$?
  local got_out got_err
  got_out=$(cat out)
  got_err=$(cat err)
  if [[ $rc -eq 2 && $got_out == "$out_want" && $got_err == "$err_want" ]]; then
    ok "$name"
  else
    no "$name rc=$rc"
    printf '    stdout: %s\n' "$got_out"
    printf '    stderr: %s\n' "$got_err"
  fi
}
check 'size=-0 lists keep and skips' 'keep' -tf bad.tar
check 'member after the bad block is listed' $'keep\nafter' -tf after.tar
check 'one notice for two bad blocks' $'first\nlater' -tf mid.tar
check 'a zero gap does not start a second notice' $'first\nlater' -i -tf gap.tar
echo "r100-a4-003: $pass passed, $fail failed"
(( fail == 0 ))
