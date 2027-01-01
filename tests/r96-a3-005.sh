#!/bin/bash
# r96-a3-005: w lays out its column header and rows as procps-ng 4.0.4 w
# does on Debian 13: USER and TTY 9 wide, FROM 16, LOGIN@ 8, then IDLE,
# JCPU and PCPU as 7-column intervals (S.CCs, M:SS, H:MMm, Ndays), " ?xdm? "
# for an X display line, "   ?   " for a zero PCPU, "-" for an empty or
# garbled FROM, and a space before WHAT, which is cut to COLUMNS less the
# fixed columns. -s, -f and -o change the header and rows as procps does.
# Everything is read from a private utmp file, process tree and tty tree.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C TZ=UTC
d=$(mktemp -d /tmp/r96-a3-005.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'enable w 2>/dev/null; [[ $(type -t w) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no w builtin'; exit 0
fi
if [[ $(getconf CLK_TCK 2>/dev/null) != 100 ]]; then
  echo 'SKIP: fixture CPU ticks assume CLK_TCK=100'; exit 0
fi
cd "$d" || exit 1

le32() { printf '\\x%02x\\x%02x\\x%02x\\x%02x' $(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24 & 255)); }
field() { local s=$1 n=$2; printf '%s' "$s"; printf '%*s' $((n - ${#s})) '' | tr ' ' '\0'; }
# procps w shows a time for a login on today's day of year, even in
# another year. Keep the date column under test across New Year.
case $(date +%m) in
  12|01) login=01Jul70; stamp=$((181 * 86400)) ;;
  *)     login=01Jan70; stamp=0 ;;
esac
# rec USER LINE PID HOST: one 384-byte Linux utmp USER_PROCESS record.
rec() {
  printf '%b' '\x07\x00\x00\x00' "$(le32 "$3")"
  field "$2" 32; field "" 4; field "$1" 32; field "$4" 256
  field "" 4; field "" 4; printf '%b' "$(le32 "$stamp")"
  field "" 4; field "" 16; field "" 20
}
{ rec alice pts/0 41 example.net; rec bob ttyB 50 ""
  rec carol :0 51 'a b'; rec dave ttyD 52 ""; } > s.utmp
[[ $(wc -c < s.utmp) == 1536 ]] || { echo 'FAIL: fixture utmp size'; exit 1; }

# Session leader 41 and foreground process 42 share tty 34816; 41 used
# 75.25 s and 42 1.50 s of CPU.
mkdir -p proc/41 proc/42 dev/pts
echo '41 (bash) S 1 41 41 34816 42 0 0 0 0 0 7000 525 0 0' > proc/41/stat
echo '42 (vi) S 41 42 41 34816 42 0 0 0 0 0 100 50 0 0' > proc/42/stat
printf 'vi\0notes\0' > proc/42/cmdline
now=$(date +%s)
: > dev/pts/0; touch -a -d "@$((now - 3700))" dev/pts/0
: > dev/ttyD;  touch -a -d "@$((now - 200000))" dev/ttyD

W() { env -u COLUMNS ${WCOLS:+COLUMNS=$WCOLS} BASHW_PROC_DIR=proc BASHW_DEV_DIR=dev \
        timeout 10 "$bash" --noprofile --norc -c 'enable w 2>/dev/null; w "$@"' w --file s.utmp "$@"; }
check() {   # LABEL WANT GOT
  [[ $3 == "$2" ]] && ok "$1" || no "$1:
got:
$3
want:
$2"
}

H='USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT'
check 'default header and rows' "$H
alice    pts/0    example.net      $login  1:01m  1:16   1.50s vi notes
bob      ttyB     -                $login  0.00s  0.00s   ?    -
carol             a-               $login ?xdm?   0.00s   ?    -
dave     ttyD     -                $login  2days  0.00s   ?    -" "$(W)"
check '-s: short header and rows' 'USER     TTY      FROM               IDLE WHAT
alice    pts/0    example.net       1:01m vi notes
bob      ttyB     -                 0.00s -
carol             a-               ?xdm?  -
dave     ttyD     -                 2days -' "$(W -s)"
check '-f: no FROM column' "USER     TTY       LOGIN@   IDLE   JCPU   PCPU  WHAT
alice    pts/0     $login  1:01m  1:16   1.50s vi notes" "$(W -f alice)"
check '-sf: short without FROM' 'USER     TTY         IDLE WHAT
alice    pts/0      1:01m vi notes' "$(W -sf alice)"
check '-o: old-style intervals' "alice    pts/0    example.net      $login  1:01   1:16m        vi notes
bob      ttyB     -                $login                 ?    -" "$(W -ho alice; W -ho bob)"
check '-p: session and process IDs before WHAT' "alice    pts/0    example.net      $login  1:01m  1:16   1.50s 41/42 vi notes
bob      ttyB     -                $login  0.00s  0.00s   ?    50/-1 -" "$(W -hp alice; W -hp bob)"
check 'WHAT is cut to COLUMNS less the fixed columns (never under 7)' \
  "alice    pts/0    example.net      $login  1:01m  1:16   1.50s vi note" "$(WCOLS=60 W -h alice)"
echo "r96-a3-005: $pass passed, $fail failed"
(( fail == 0 ))
