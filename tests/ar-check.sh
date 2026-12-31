#!/usr/bin/env bash
# tests/ar-check.sh [BINARY] — truncated header, extract cleanup, archive links
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "ar-check: missing binary $BX"; exit 1; }
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
B(){ "$BX" -c 'PATH=; "$@"' _ "$@"; }
# Run the builtin with cwd in the scratch dir so ar x writes stay there.
C(){
  local cmd=$1; shift
  "$BX" -c 'PATH=; cd "$1"; shift; eval "$1"' _ "$d" "$cmd"
}
GNU=/usr/bin/ar

t=$(B type -t ar 2>/dev/null) || t=
[[ $t == builtin ]] && ok "ar is a builtin with empty PATH" || no "type -t ar -> '$t'"

printf '%s' '!<arch>
X' > "$d/partial.a"
B ar t "$d/partial.a" >/dev/null 2>"$d/err"; rc=$?
if [[ $rc != 0 ]]; then
  ok "ar t partial.a fails"
else
  no "ar truncated header rc=$rc err=$(cat "$d/err")"
fi
if [[ -x $GNU ]]; then
  "$GNU" t "$d/partial.a" >/dev/null 2>"$d/gerr"; grc=$?
  [[ $grc != 0 ]] && ok "GNU ar t partial.a fails" || no "GNU rc=$grc"
fi

B ar --help >"$d/help" 2>&1; rc=$?
[[ $rc == 0 && -s $d/help ]] && ok "--help exits 0 with usage" \
  || no "--help rc=$rc out=$(cat "$d/help")"

# --- extract: member name is an existing directory ---
printf 'body\n' > "$d/mem.txt"
( cd "$d" && "$GNU" rcs dir.a mem.txt )
mv "$d/mem.txt" "$d/mem.txt.bak"
mkdir "$d/mem.txt"
C 'ar x dir.a' >/dev/null 2>"$d/xdir.err"; rc=$?
[[ $rc != 0 && -d $d/mem.txt ]] && ok "ar x onto a directory fails; directory remains" \
  || no "x-dir rc=$rc dir=$(ls -ld "$d/mem.txt" 2>&1) err=$(cat "$d/xdir.err")"
if [[ -x $GNU ]]; then
  ( cd "$d" && "$GNU" x dir.a ) >/dev/null 2>"$d/gxdir.err"; grc=$?
  [[ $grc != 0 && -d $d/mem.txt ]] && ok "GNU ar x onto a directory fails" \
    || no "GNU x-dir rc=$grc"
fi
rmdir "$d/mem.txt"
mv "$d/mem.txt.bak" "$d/mem.txt"

fdlog=$("$BX" -c '
PATH=
cd "$1"
/bin/rm -f mem.txt
/bin/mkdir mem.txt
# ls/wc are not in an ar-only binary; count /proc fds with the shell.
set -- /proc/$$/fd/*
b=$#
i=0
while [[ $i -lt 5 ]]; do
  ar x dir.a >/dev/null
  i=$((i+1))
done
set -- /proc/$$/fd/*
a=$#
printf "before=%s after=%s\n" "$b" "$a"
' _ "$d" 2>"$d/fd.err")
before=${fdlog#before=}; before=${before%% after=*}; after=${fdlog##*after=}
[[ -n $before && $before == "$after" ]] && ok "failed ar x onto a directory leaks no fds ($before)" \
  || no "fd leak '$fdlog' err=$(cat "$d/fd.err")"

# --- ar r through a symlink archive: symlink remains, target rewritten ---
printf 'one\n' > "$d/one.txt"
cp "$d/dir.a" "$d/real.a"
ln -s real.a "$d/link.a"
ino_before=$(stat -c '%i' "$d/real.a")
C 'ar r link.a one.txt' >/dev/null 2>"$d/rsym.err"; rc=$?
ino_after=$(stat -c '%i' "$d/real.a")
[[ $rc == 0 && -L $d/link.a && $(readlink "$d/link.a") == real.a && $ino_before == "$ino_after" ]] \
  && ok "ar r via symlink keeps the symlink and target inode" \
  || no "r-sym rc=$rc link=$(ls -l "$d/link.a") ino $ino_before->$ino_after err=$(cat "$d/rsym.err")"
if [[ -x $GNU ]]; then
  cp "$d/dir.a" "$d/greal.a"
  ln -s greal.a "$d/glink.a"
  gino_b=$(stat -c '%i' "$d/greal.a")
  ( cd "$d" && "$GNU" r glink.a one.txt ) >/dev/null
  gino_a=$(stat -c '%i' "$d/greal.a")
  [[ -L $d/glink.a && $gino_b == "$gino_a" ]] && ok "GNU ar r via symlink keeps link and inode" \
    || no "GNU r-sym ino $gino_b->$gino_a"
fi

# --- ar r through a hard link: same inode kept ---
cp "$d/dir.a" "$d/hard1.a"
ln "$d/hard1.a" "$d/hard2.a"
hino=$(stat -c '%i' "$d/hard1.a")
hn=$(stat -c '%h' "$d/hard1.a")
C 'ar r hard2.a one.txt' >/dev/null 2>"$d/rhard.err"; rc=$?
hino2=$(stat -c '%i' "$d/hard1.a")
hn2=$(stat -c '%h' "$d/hard1.a")
[[ $rc == 0 && $hino == "$hino2" && $hn == 2 && $hn2 == 2 ]] \
  && ok "ar r via hard link keeps nlink=2 and the same inode" \
  || no "r-hard rc=$rc ino $hino->$hino2 nlink $hn->$hn2 err=$(cat "$d/rhard.err")"
if [[ -x $GNU ]]; then
  cp "$d/dir.a" "$d/ghard1.a"
  ln "$d/ghard1.a" "$d/ghard2.a"
  ( cd "$d" && "$GNU" r ghard2.a one.txt ) >/dev/null
  [[ $(stat -c '%h' "$d/ghard1.a") == 2 && $(stat -c '%i' "$d/ghard1.a") == $(stat -c '%i' "$d/ghard2.a") ]] \
    && ok "GNU ar r via hard link keeps nlink=2" \
    || no "GNU r-hard nlink=$(stat -c '%h' "$d/ghard1.a")"
fi

# --- ar x over an existing symlink member name: follow and overwrite target ---
mkdir "$d/xsym"
printf 'payload-bytes\n' > "$d/xsym/payload"
( cd "$d/xsym" && "$GNU" rcs xsym.a payload )
rm -f "$d/xsym/payload"
printf 'OLDDEST' > "$d/xsym/target.dat"
ln -s target.dat "$d/xsym/payload"
"$BX" -c 'PATH=; cd "$1"; ar x xsym.a' _ "$d/xsym" >/dev/null 2>"$d/xsym.err"; rc=$?
[[ $rc == 0 && -L $d/xsym/payload && $(readlink "$d/xsym/payload") == target.dat \
   && $(cat "$d/xsym/target.dat") == payload-bytes ]] \
  && ok "ar x over a symlink follows and overwrites the target" \
  || no "x-sym rc=$rc link=$(ls -l "$d/xsym/payload") target=$(cat "$d/xsym/target.dat" 2>/dev/null) err=$(cat "$d/xsym.err")"
if [[ -x $GNU ]]; then
  rm -f "$d/xsym/payload"
  printf 'OLDDEST' > "$d/xsym/target.dat"
  ln -s target.dat "$d/xsym/payload"
  ( cd "$d/xsym" && "$GNU" x xsym.a )
  [[ -L $d/xsym/payload && $(cat "$d/xsym/target.dat") == payload-bytes ]] \
    && ok "GNU ar x over a symlink follows and overwrites the target" \
    || no "GNU x-sym target=$(cat "$d/xsym/target.dat" 2>/dev/null)"
fi

# --- extract write error: member larger than stdio buffer onto /dev/full ---
python3 -c 'open("'"$d"'/big","wb").write(b"B"*8192)'
( cd "$d" && "$GNU" rcs full.a big )
rm -f "$d/big"
ln -s /dev/full "$d/big"
C 'ar x full.a' >/dev/null 2>"$d/full.err"; rc=$?
# GNU unlinks the dest name after a write error (the symlink is gone).
[[ $rc != 0 && ! -e $d/big ]] && grep -qi 'space\|write\|device' "$d/full.err" \
  && ok "ar x onto /dev/full fails; dest unlinked as GNU does" \
  || no "x-full rc=$rc leftover=$(ls -l "$d/big" 2>&1) err=$(cat "$d/full.err")"
if [[ -x $GNU ]]; then
  rm -f "$d/big"
  ln -s /dev/full "$d/big"
  ( cd "$d" && "$GNU" x full.a ) >/dev/null 2>"$d/gfull.err"; grc=$?
  [[ $grc != 0 && ! -e $d/big ]] && ok "GNU ar x onto /dev/full fails and unlinks dest" \
    || no "GNU x-full rc=$grc leftover=$(ls -l "$d/big" 2>&1) err=$(cat "$d/gfull.err")"
fi

# --- short member body: GNU rejects extract; dest must not appear ---
python3 -c '
name="short/".ljust(16)
hdr=name+"0".ljust(12)+"0".ljust(6)+"0".ljust(6)+"100644  "+"100".ljust(10)+"`\n"
open("'"$d"'/short.a","wb").write(b"!<arch>\n"+hdr.encode()+b"abc")
'
rm -f "$d/short"
C 'ar x short.a' >/dev/null 2>"$d/short.err"; rc=$?
[[ $rc != 0 && ! -e $d/short ]] && ok "ar x short member body fails; no dest file" \
  || no "short-x rc=$rc exists=$(ls -l "$d/short" 2>&1) err=$(cat "$d/short.err")"
printf 'EXISTING' > "$d/short"
C 'ar x short.a' >/dev/null 2>"$d/short2.err"; rc=$?
got=$(cat "$d/short")
[[ $rc != 0 && $got == EXISTING ]] && ok "ar x short body leaves an existing dest alone" \
  || no "short-exist rc=$rc bytes='$got'"
if [[ -x $GNU ]]; then
  rm -f "$d/short"
  ( cd "$d" && "$GNU" x short.a ) >/dev/null 2>"$d/gshort.err"; grc=$?
  [[ $grc != 0 && ! -e $d/short ]] && ok "GNU ar x short member body fails; no dest" \
    || no "GNU short-x rc=$grc"
fi

# --- r with a/b/i moves an existing member next to the position member ---
# Expected orders are GNU ar 2.44's, including its quirk of leaving the old
# member unreplaced when its new slot is the one it already holds.
pos_case(){ # ARGS... ; prints "order | b c" after r on [a.o b.o c.o]
  local w=$d/pos; rm -rf "$w"; mkdir "$w"
  printf a > "$w/a.o"; printf b > "$w/b.o"; printf c > "$w/c.o"
  "$BX" -c 'PATH=; cd "$1"; ar rc l.a a.o b.o c.o' _ "$w" 2>/dev/null
  printf B > "$w/b.o"; printf C > "$w/c.o"; printf d > "$w/d.o"; printf e > "$w/e.o"
  "$BX" -c 'PATH=; cd "$1"; shift; ar "$@" || echo "rc=$?"
    printf "%s " $(ar t l.a); printf "| %s %s" "$(ar p l.a b.o)" "$(ar p l.a c.o)"' _ "$w" "$@" 2>&1
}
pos_check(){ # EXPECTED ARGS...
  local want=$1; shift
  local got; got=$(pos_case "$@")
  [[ $got == "$want" ]] && ok "ar $* -> $want" || no "ar $*: got '$got' want '$want'"
}
pos_check 'a.o c.o b.o | b C' rb b.o l.a c.o
pos_check 'a.o c.o b.o | b C' ra a.o l.a c.o
pos_check 'a.o c.o b.o | b C' ri b.o l.a c.o
pos_check 'c.o d.o a.o b.o | b C' rb a.o l.a c.o d.o
pos_check 'a.o e.o d.o c.o b.o | b C' ra a.o l.a c.o d.o e.o
pos_check 'c.o b.o a.o | B c' ra c.o l.a a.o b.o
pos_check 'a.o b.o c.o d.o | b C' rb zz.o l.a c.o d.o
pos_check 'a.o b.o c.o | B c' ra b.o l.a b.o
pos_check 'a.o b.o c.o | b c' rb b.o l.a b.o
pos_check 'a.o b.o c.o | B C' r l.a c.o b.o

# --- r on duplicate member names: GNU ar 2.44 puts a replacement after the
# first member with the old member's name, which may be one this run added
# (r98-c-001). Setup: [a.o a.o b.o c.o] with bodies a a2 b c, or [a b a b a].
dup_case(){ # SETUP ARGS... ; prints "order | bodies"
  local w=$d/dup setup=$1; shift; rm -rf "$w"; mkdir -p "$w/d"
  printf A > "$w/A"; printf B > "$w/B"; printf D > "$w/d/a.o"
  "$BX" -c 'PATH=; cd "$1"; q(){ printf "$1" > "$2"; ar q l.a "$2"; }
    if [[ $2 == abab ]]; then q a a.o; q b b.o; q a a.o; q b b.o; q a a.o
    else q a a.o; q a2 a.o; q b b.o; q c c.o; fi' _ "$w" "$setup" 2>/dev/null
  mv "$w/A" "$w/a.o"; mv "$w/B" "$w/b.o"
  "$BX" -c 'PATH=; cd "$1"; shift; ar "$@" || echo "rc=$?"
    printf "%s " $(ar t l.a); printf "| %s" "$(ar p l.a)"' _ "$w" "$@" 2>&1
}
dup_check(){ # EXPECTED SETUP ARGS...
  local want=$1 setup=$2; shift 2
  local got; got=$(dup_case "$setup" "$@")
  [[ $got == "$want" ]] && ok "[$setup] ar $* -> $want" || no "[$setup] ar $*: got '$got' want '$want'"
}
dup_check 'a.o a.o b.o c.o | Aa2bc' aabc r l.a a.o a.o
dup_check 'a.o a.o b.o c.o | Aa2bc' aabc r l.a a.o a.o a.o
dup_check 'a.o a.o b.o c.o | DDbc' aabc r l.a d/a.o d/a.o
dup_check 'a.o a.o b.o c.o | DAbc' aabc r l.a d/a.o a.o
dup_check 'a.o a.o a.o b.o b.o | AAAbb' abab r l.a a.o a.o a.o
dup_check 'a.o a.o b.o b.o a.o | AABBa' abab r l.a b.o a.o b.o a.o
dup_check 'a.o a.o b.o b.o a.o | AAbba' abab rb b.o l.a a.o a.o

# --- ru: a member kept by u is checked again by a later input of the same
# name, and v names inputs as given (r98-c-002). [x.o b.o], x.o dated 2020.
upd_case(){ # ARGS... ; prints "verbose | order | bodies"
  local w=$d/upd; rm -rf "$w"; mkdir -p "$w/d1" "$w/d2"
  printf x > "$w/x.o"; printf n > "$w/b.o"; touch -d 2020-01-01 "$w/x.o"
  "$BX" -c 'PATH=; cd "$1"; ar rcU l.a x.o b.o' _ "$w" 2>/dev/null
  printf X1 > "$w/d1/x.o"; printf X2 > "$w/d2/x.o"; touch -d 2010-01-01 "$w/d1/x.o"
  "$BX" -c 'PATH=; cd "$1"; shift; v=$(ar "$@" 2>&1) || v+=" rc=$?"
    printf "%s | " "$(echo $v)"; printf "%s " $(ar t l.a); printf "| %s" "$(ar p l.a)"' _ "$w" "$@" 2>&1
}
upd_check(){ # EXPECTED ARGS...
  local want=$1; shift
  local got; got=$(upd_case "$@")
  [[ $got == "$want" ]] && ok "ar $* -> $want" || no "ar $*: got '$got' want '$want'"
}
upd_check 'r - d2/x.o | x.o b.o | X2n' rvuU l.a d1/x.o d2/x.o
upd_check ' | x.o b.o | X2n' ruU l.a d1/x.o d1/x.o d2/x.o
upd_check 'r - d2/x.o a - d1/x.o a - d2/x.o | x.o b.o x.o x.o | X2nX1X2' rvuU l.a d2/x.o d1/x.o d2/x.o
upd_check 'r - d2/x.o | b.o x.o | nX2' rvuUa b.o l.a d1/x.o d2/x.o
upd_check 'r - d1/x.o a - d2/x.o | x.o b.o x.o | X1nX2' rvU l.a d1/x.o d2/x.o
upd_check 'a - d1/x.o | x.o b.o x.o | xnX1' qvU l.a d1/x.o

# --- u with D in effect, explicitly or by default: GNU ar 2.44 prints its
# warning but still compares times (r98-c-003). [x.o b.o] made with SETUP
# (rcU: real 2020 times; rc: deterministic, mtime 0); d1/x.o (X1) is dated
# 2010, d2/x.o (X2) 2024. Output, member order and bodies are fixed strings
# from GNU ar; with GNU ar on the host the archive bytes are compared too.
ud_run(){ # AR-CMD SETUP ARGS... ; leaves $d/ud/l.a, prints "stdout | stderr | rc | order | bodies"
  local w=$d/ud ar=$1 setup=$2; shift 2; rm -rf "$w"; mkdir -p "$w/d1" "$w/d2"
  printf x > "$w/x.o"; printf n > "$w/b.o"; printf X1 > "$w/d1/x.o"; printf X2 > "$w/d2/x.o"
  touch -d '2020-01-01 00:00:00 UTC' "$w/x.o" "$w/b.o"
  touch -d '2010-01-01 00:00:00 UTC' "$w/d1/x.o"; touch -d '2024-01-01 00:00:00 UTC' "$w/d2/x.o"
  "$BX" -c 'cd "$1"; ar=$2; shift 2; A(){ if [[ $ar == builtin ]]; then (PATH=; ar "$@"); else (exec -a ar "$ar" "$@"); fi; }
    A "$1" l.a x.o b.o 2>/dev/null; shift
    v=$(A "$@" 2>../ud.err); rc=$?
    printf "%s | %s | %s | " "$(echo $v)" "$(echo $(<../ud.err))" $rc
    printf "%s " $(A t l.a); printf "| %s" "$(A p l.a)"' _ "$w" "$ar" "$setup" "$@" 2>&1
}
ud_check(){ # EXPECTED SETUP ARGS...
  local want=$1; shift
  local got; got=$(ud_run builtin "$@")
  [[ $got == "$want" ]] && ok "[$1] ar ${*:2} -> $want" || no "[$1] ar ${*:2}: got '$got' want '$want'"
  [[ -x $GNU ]] || return 0
  cp "$d/ud/l.a" "$d/ud-bi.a"; got=$(ud_run "$GNU" "$@")
  [[ $got == "$want" ]] || no "[$1] GNU ar ${*:2}: got '$got' want '$want'"
  cmp -s "$d/ud/l.a" "$d/ud-bi.a" && ok "[$1] ar ${*:2}: archive bytes match GNU ar" \
    || no "[$1] ar ${*:2}: archive bytes differ from GNU ar"
}
wD="ar: \`u' is not meaningful with the \`D' option - replacement will always happen."
wd="ar: \`u' modifier ignored since \`D' is the default (see \`U')"
ud_check " | $wd | 0 | x.o b.o | xn" rcU rvu l.a d1/x.o
ud_check " | $wD | 0 | x.o b.o | xn" rcU rvuD l.a d1/x.o
ud_check "r - d2/x.o | $wd | 0 | x.o b.o | X2n" rcU rvu l.a d2/x.o
ud_check "r - d2/x.o | $wD | 0 | x.o b.o | X2n" rcU rvuD l.a d1/x.o d2/x.o
ud_check "r - d2/x.o a - d1/x.o | $wd | 0 | x.o b.o x.o | X2nX1" rcU rvu l.a d2/x.o d1/x.o
ud_check "r - d2/x.o | $wD | 0 | b.o x.o | nX2" rcU rvuDa b.o l.a d1/x.o d2/x.o
ud_check "r - d1/x.o | $wd | 0 | x.o b.o | X1n" rc rvu l.a d1/x.o
ud_check "r - d1/x.o | $wD | 0 | x.o b.o | X1n" rc rvuD l.a d1/x.o
ud_check "r - d1/x.o a - d2/x.o | $wD | 0 | x.o b.o x.o | X1nX2" rc rvuD l.a d1/x.o d2/x.o

# --- u with any operation but r: GNU ar 2.44 refuses it before touching the
# archive (r98-c-004). s alone takes u. Same fixtures as above; the archive
# bytes are compared with GNU ar's as well.
wu="ar: \`u' is only meaningful with the \`r' option."
ud_check " | $wu | 1 | x.o b.o | xn" rcU qvu l.a d1/x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU qvuU l.a d2/x.o
ud_check " | $wu | 1 | x.o b.o | xn" rc qvuD l.a d2/x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU qu l.a d2/x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU du l.a x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU mvu l.a x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU mau b.o l.a x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU pu l.a x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU tvu l.a
ud_check " | $wu | 1 | x.o b.o | xn" rcU xu l.a b.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU xNu 1 l.a x.o
ud_check " | $wu | 1 | x.o b.o | xn" rcU sxu l.a x.o
ud_check " |  | 0 | x.o b.o | xn" rcU su l.a
# q with s or S runs as r in GNU ar, so u applies there.
ud_check "r - d2/x.o | $wd | 0 | x.o b.o | X2n" rcU qvsu l.a d1/x.o d2/x.o
ud_check "r - d2/x.o |  | 0 | x.o b.o | X2n" rcU qvsuU l.a d2/x.o
ud_check " |  | 0 | x.o b.o | xn" rcU qvSuU l.a d1/x.o
ud_check " | $wd | 0 | x.o b.o | xn" rcU sqvu l.a d1/x.o
ud_check "r - d1/x.o | $wD | 0 | x.o b.o | X1n" rc qvSuD l.a d1/x.o
ud_check "r - d1/x.o |  | 0 | x.o b.o | X1n" rcU qvs l.a d1/x.o
# A missing archive is not created.
for args in "qvu n.a x.o" "qvuD n.a x.o" "qvuU n.a x.o" "du n.a x.o" "tu n.a"; do
  for a in builtin "$GNU"; do
    [[ $a == builtin || -x $a ]] || continue
    rm -f "$d/n.a"; printf x > "$d/x.o"
    got=$("$BX" -c 'cd "$1"; shift; a=$1; shift
      if [[ $a == builtin ]]; then (PATH=; ar "$@"); else (exec -a ar "$a" "$@"); fi' _ "$d" "$a" $args 2>&1)
    rc=$?; [[ -e $d/n.a ]] && rc+=" created"
    [[ "$got | $rc" == "$wu | 1" ]] && ok "[${a##*/}] ar $args -> $wu; no archive" \
      || no "[${a##*/}] ar $args: got '$got | $rc'"
  done
done

# --- GNU ar 2.44 modifier combinations (r98-c-005). Fixture in $d/gx:
# a.o b.o c.o dated 2020, an archive l.a of them made with SETUP (rcU, rc,
# rcTU (thin) or none), then a newer b.o and a new d.o. The result is
# "stdout | stderr | rc | l.a magic and size | files"; GNU's usage and V
# texts read as <usage> and <version>. With GNU ar on the host it must give
# the same string, and the archive bytes must match.
GX_USAGE=$(cat <<'GXEOF'
Usage: ar [emulation options] [-]{dmpqrstx}[abcDfilMNoOPsSTuvV] [--plugin <name>] [member-name] [count] archive-file file...
       ar -M [<mri-script]
 commands:
  d            - delete file(s) from the archive
  m[ab]        - move file(s) in the archive
  p            - print file(s) found in the archive
  q[f]         - quick append file(s) to the archive
  r[ab][f][u]  - replace existing or insert new file(s) into the archive
  s            - act as ranlib
  t[O][v]      - display contents of the archive
  x[o]         - extract file(s) from the archive
 command specific modifiers:
  [a]          - put file(s) after [member-name]
  [b]          - put file(s) before [member-name] (same as [i])
  [D]          - use zero for timestamps and uids/gids (default)
  [U]          - use actual timestamps and uids/gids
  [N]          - use instance [count] of name
  [f]          - truncate inserted file names
  [P]          - use full path names when matching
  [o]          - preserve original dates
  [O]          - display offsets of files in the archive
  [u]          - only replace files that are newer than current archive contents
 generic modifiers:
  [c]          - do not warn if the library had to be created
  [s]          - create an archive index (cf. ranlib)
  [l <text> ]  - specify the dependencies of this library
  [S]          - do not build a symbol table
  [T]          - deprecated, use --thin instead
  [v]          - be verbose
  [V]          - display the version number
  @<file>      - read options from <file>
  --target=BFDNAME - specify the target object format as BFDNAME
  --output=DIRNAME - specify the output directory for extraction operations
  --record-libdeps=<text> - specify the dependencies of this library
  --thin       - make a thin archive
 optional:
  --plugin <p> - load the specified plugin
 emulation options:
  No emulation specific options
ar: supported targets: elf64-x86-64 elf32-i386 elf32-iamcu elf32-x86-64 pei-i386 pe-x86-64 pei-x86-64 elf64-little elf64-big elf32-little elf32-big pe-bigobj-x86-64 pe-i386 pdb srec symbolsrec verilog tekhex binary ihex plugin
GXEOF
)
# GNU ends the "emulation options:" line with a space.
GX_USAGE=${GX_USAGE/$'emulation options:\n'/$'emulation options: \n'}
GX_VERSION=$(cat <<'GXEOF'
GNU ar (GNU Binutils for Debian) 2.44
Copyright (C) 2025 Free Software Foundation, Inc.
This program is free software; you may redistribute it under the terms of
the GNU General Public License version 3 or (at your option) any later version.
This program has absolutely no warranty.
GXEOF
)
gx_run(){ # AR SETUP ARGS...
  local w=$d/gx ar=$1 setup=$2 out err rc arch; shift 2; rm -rf "$w"; mkdir -p "$w"
  printf 'aaa\n' > "$w/a.o"; printf 'bb\n' > "$w/b.o"; printf 'ccccc\n' > "$w/c.o"
  touch -d '2020-01-01 00:00:00 UTC' "$w/a.o" "$w/b.o" "$w/c.o"
  case $setup in
    U) ( cd "$w" && "$BX" -c 'PATH=; ar rcU l.a a.o b.o c.o' ) ;;
    D) ( cd "$w" && "$BX" -c 'PATH=; ar rc l.a a.o b.o c.o' ) ;;
    T) ( cd "$w" && "$BX" -c 'PATH=; ar rcTU l.a a.o b.o c.o' ) ;;
  esac
  rm -f "$d/gx-pre.a"; [[ -e $w/l.a ]] && cp "$w/l.a" "$d/gx-pre.a"
  printf 'BBBB\n' > "$w/b.o"; printf 'dd\n' > "$w/d.o"
  touch -d '2021-01-01 00:00:00 UTC' "$w/b.o" "$w/d.o"
  if [[ $ar == builtin ]]; then
    ( cd "$w" && TZ=UTC "$BX" -c 'PATH=; ar "$@"' _ "$@" ) > "$d/gx.out" 2> "$d/gx.err"; rc=$?
  else
    ( cd "$w" && TZ=UTC exec -a ar "$ar" "$@" ) > "$d/gx.out" 2> "$d/gx.err"; rc=$?
  fi
  out=$(<"$d/gx.out"); err=$(<"$d/gx.err")
  # The first line is GNU's. What follows says whose code it is.
  if [[ $ar == builtin ]]; then
    [[ $out == "${GX_VERSION%%$'\n'*}"$'\nThis is the command of Bash OS '* && $out != *Foundation* ]] && out='<version>'
  else [[ $out == "$GX_VERSION" ]] && out='<version>'; fi
  [[ $err == *"$GX_USAGE" ]] && err="${err%"$GX_USAGE"}<usage>"
  arch=-; [[ -e $w/l.a ]] && arch="$(head -c 7 "$w/l.a") $(stat -c %s "$w/l.a")"
  printf '%s | %s | %s | %s | %s' "${out//$'\n'/ }" "${err//$'\n'/ }" "$rc" "$arch" "$(cd "$w" && echo *)"
}
gx_check(){ # EXPECTED SETUP ARGS...
  local want=$1 got; shift
  got=$(gx_run builtin "$@")
  [[ $got == "$want" ]] && ok "[$1] ar ${*:2} -> $want" || no "[$1] ar ${*:2}: got '$got' want '$want'"
  [[ -x $GNU ]] || return 0
  rm -f "$d/gx-bi.a"; [[ -e $d/gx/l.a ]] && cp "$d/gx/l.a" "$d/gx-bi.a"
  got=$(gx_run "$GNU" "$@")
  [[ $got == "$want" ]] || no "[$1] GNU ar ${*:2}: got '$got' want '$want'"
  if [[ -e $d/gx/l.a ]]; then
    cmp -s "$d/gx/l.a" "$d/gx-bi.a" && ok "[$1] ar ${*:2}: archive bytes match GNU ar" \
      || no "[$1] ar ${*:2}: archive bytes differ from GNU ar"
  fi
}
# Parsing as GNU ar: every operation takes the a/b/i position operand
# (only r, q and m use it); s and t with s act as ranlib on the first
# operand; a word without an operation is split again; l takes the next
# split letter or word.
gx_check " |  | 0 | !<arch> 138 | a.o b.o c.o d.o l.a" U da c.o l.a b.o
gx_check "bb |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U pa c.o l.a b.o
gx_check "rw-r--r-- 0/0      3 Jan  1 00:00 1970 b.o |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" D tbv c.o l.a b.o
gx_check " |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U xi c.o l.a b.o
gx_check " |  | 0 | !<arch> 332 | a.o b.o c.o d.o l.a" U qa c.o l.a b.o d.o
gx_check " | ar: creating l.a | 0 | !<arch> 138 | a.o b.o c.o d.o l.a" none qb c.o l.a b.o d.o
gx_check " | ar: c.o: file format not recognized | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U sa c.o l.a
gx_check " | ar: l.a: No such file or directory | 9 | - | a.o b.o c.o d.o" none ta c.o l.a b.o
gx_check " |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U s l.a a.o
gx_check " | ar: 'l.a': No such file | 1 | - | a.o b.o c.o d.o" none su l.a a.o
gx_check " | ar: '1': No such file | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U sN 1 l.a
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U sS l.a
gx_check " |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U ts l.a
gx_check " | ar: 'l.a': No such file | 1 | - | a.o b.o c.o d.o" none tvs l.a
gx_check " |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U st l.a b.o
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U u l.a
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U v l.a
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U c l.a b
gx_check " | -a: invalid option -- '.' <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U a c.o l.a
gx_check " | -N: invalid option -- '1' <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U N 1 l.a
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U qu
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U t
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U ra c.o
gx_check " | <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U xN 1
gx_check " | ar: \`N' is only meaningful with the \`x' and \`d' options. | 1 | - | a.o b.o c.o d.o" none tN x l.a
gx_check " | ar: invalid option -- 'z' <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U qz l.a b.o
gx_check " | ar: two different operation options specified | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U tt l.a
gx_check " | ar: unrecognized option '--frob' <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U --frob l.a
gx_check " | ar: option requires an argument -- 'l' <usage> | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U ql
gx_check "<version> |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U V
gx_check "<version> |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U qV l.a
gx_check "<version> |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U tV
gx_check " | ar: two different operation options specified | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U Vqm
gx_check " | ar: creating x | 0 | !<arch> 202 | a.o b.o c.o d.o l.a x" U qlu x l.a a.o
gx_check " | ar: creating foo | 0 | !<arch> 202 | a.o b.o c.o d.o foo l.a" U rlc foo l.a b.o
gx_check "r - b.o a - __.LIBDEP a - d.o |  | 0 | !<arch> 332 | a.o b.o c.o d.o l.a" U -rvlfoo l.a b.o d.o
gx_check " | ar: libdeps specified more than once | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U -rl foo -l bar l.a b.o
gx_check " | no entry __.LIBDEP in archive | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U -tl foo l.a
gx_check "d - a.o No member named \`__.LIBDEP' |  | 0 | !<arch> 138 | a.o b.o c.o d.o l.a" U -dvl foo l.a a.o
gx_check " |  | 0 | !<arch> 266 | a.o b.o c.o d.o l.a" U rSs l.a d.o
gx_check "ccccc aaa |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U p l.a c.o a.o
gx_check " | no entry a.o in archive | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U x l.a c.o a.o a.o
# d, m, q and r as GNU ar: a missing archive is created empty first and
# kept when nothing changes; the archive is written only when changed; m
# with a member it cannot find is fatal and writes nothing; m with c runs
# as r; v names files as given; a missing input stops r after the inputs
# before it; r and q refuse to change thin to normal or back.
gx_check " | ar: creating l.a ar: no entry b.o in archive l.a! | 1 | - | a.o b.o c.o d.o" none m l.a b.o
gx_check " | ar: creating l.a ar: no entry b.o in archive l.a! | 1 | - | a.o b.o c.o d.o" none mT l.a b.o
gx_check " | ar: no entry zz.o in archive l.a! | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U m l.a zz.o
gx_check "m - a.o | ar: no entry zz.o in archive l.a! | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U mv l.a a.o zz.o
gx_check "m - ./a.o |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U mv l.a ./a.o
gx_check " | ar: creating l.a | 0 | !<arch> 8 | a.o b.o c.o d.o l.a" none m l.a
gx_check " |  | 0 | !<arch> 204 | a.o b.o c.o d.o l.a" U mc l.a b.o
gx_check "r - b.o |  | 0 | !<arch> 204 | a.o b.o c.o d.o l.a" D mcv l.a b.o
gx_check " |  | 0 | !<arch> 74 | a.o b.o c.o d.o l.a" none mc l.a b.o
gx_check " |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U mca a.o l.a c.o
gx_check " | ar: zz.o: No such file or directory | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U mc l.a zz.o
gx_check "d - ./b.o |  | 0 | !<arch> 138 | a.o b.o c.o d.o l.a" U dv l.a ./b.o
gx_check " | ar: creating l.a | 0 | !<arch> 8 | a.o b.o c.o d.o l.a" none d l.a b.o
gx_check " | ar: creating l.a | 0 | !<arch> 8 | a.o b.o c.o d.o l.a" none dT l.a b.o
gx_check " |  | 0 | !<arch> 202 | a.o b.o c.o d.o l.a" U d l.a __.SYMDEF
gx_check " | ar: creating l.a | 0 | !<arch> 8 | a.o b.o c.o d.o l.a" none r l.a
gx_check "r - b.o | ar: zz.o: No such file or directory | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U rv l.a b.o zz.o
gx_check "a - d.o | ar: creating l.a ar: zz.o: No such file or directory | 1 | - | a.o b.o c.o d.o" none rv l.a d.o zz.o
gx_check " | ar: Cannot convert existing thin library l.a to normal format | 1 | !<thin> 264 | a.o b.o c.o d.o l.a" T r l.a d.o
gx_check " | ar: Cannot convert existing library l.a to thin format | 1 | !<arch> 202 | a.o b.o c.o d.o l.a" U rT l.a d.o
gx_check " |  | 0 | !<thin> 328 | a.o b.o c.o d.o l.a" T rT l.a d.o
# T with d, m, m with c or s on a normal archive with members: GNU ar
# writes a thin archive that refers to the members of the archive it
# replaces ("/0:8"), losing them, and then reads it as malformed. The
# builtin refuses as GNU ar refuses r and q, and leaves the archive as it
# was (a deliberate difference, so there is no GNU comparison here).
own_check(){ # EXPECTED SETUP ARGS... ; the builtin only; l.a must be unchanged
  local want=$1 got; shift
  got=$(gx_run builtin "$@")
  [[ $got == "$want" ]] && ok "[$1] ar ${*:2} -> $want" || no "[$1] ar ${*:2}: got '$got' want '$want'"
  cmp -s "$d/gx/l.a" "$d/gx-pre.a" && ok "[$1] ar ${*:2}: archive unchanged" \
    || no "[$1] ar ${*:2}: archive changed"
}
wT=" | ar: Cannot convert existing library l.a to thin format | 1 | !<arch> 202 | a.o b.o c.o d.o l.a"
own_check "$wT" U dT l.a b.o
own_check "$wT" D dTv l.a b.o
own_check "$wT" U mT l.a b.o
own_check "$wT" U mTa c.o l.a a.o
own_check "$wT" U sT l.a
own_check "$wT" U tsT l.a
own_check "$wT" D mcT l.a b.o
own_check "$wT" U mcTv l.a b.o d.o
own_check "$wT" U dTv l.a zz.o
# Without members to lose, T makes or keeps a thin archive as GNU ar does.
gx_check " |  | 0 | !<thin> 134 | a.o b.o c.o d.o l.a" none mcT l.a b.o
gx_check " |  | 0 | !<thin> 388 | a.o b.o c.o d.o l.a" T qT l.a d.o d.o
gx_check " |  | 0 | !<thin> 324 | a.o b.o c.o d.o l.a" none qcT l.a a.o a.o b.o a.o

# Thin archives that refer to members of a normal archive ("/K:OFF", as
# GNU ar writes for T with an archive operand): read,
# listed with offsets and rewritten as GNU ar does. Each step's output and
# status, after [a.o b.o c.o] -> l.a (rcU); fixed strings from GNU ar 2.44.
nest_run(){ # AR STEP...
  local w=$d/nest ar=$1 c r rc out=; shift; rm -rf "$w"; mkdir -p "$w"
  printf 'aaa\n' > "$w/a.o"; printf 'bb\n' > "$w/b.o"; printf 'ccccc\n' > "$w/c.o"; printf 'dd\n' > "$w/d.o"
  touch -d '2020-01-01 00:00:00 UTC' "$w/a.o" "$w/b.o" "$w/c.o" "$w/d.o"
  for c in "rcU l.a a.o b.o c.o" "$@"; do
    if [[ $ar == builtin ]]; then r=$(cd "$w" && "$BX" -c 'PATH=; ar "$@"' _ $c 2>&1); rc=$?
    else r=$(cd "$w" && exec -a ar "$ar" $c 2>&1); rc=$?; fi
    out+="${r//$'\n'/ } ($rc); "
  done
  printf '%s' "$out"
}
nest_check(){ # EXPECTED STEP...
  local want=$1 got; shift
  got=$(nest_run builtin "$@")
  [[ $got == "$want" ]] && ok "ar ${*/#/; } -> $want" || no "ar ${*/#/; }: got '$got' want '$want'"
  [[ -x $GNU ]] || return 0
  cp "$d/nest/$NEST_ARCH" "$d/nest-bi.a" 2>/dev/null
  got=$(nest_run "$GNU" "$@")
  [[ $got == "$want" ]] || no "GNU ar ${*/#/; }: got '$got' want '$want'"
  cmp -s "$d/nest/$NEST_ARCH" "$d/nest-bi.a" && ok "ar ${*/#/; }: $NEST_ARCH bytes match GNU ar" \
    || no "ar ${*/#/; }: $NEST_ARCH bytes differ from GNU ar"
}
NEST_ARCH=t.a
nest_check " (0);  (0); a.o b.o c.o d.o (0); a.o 0x44 b.o 0x84 c.o 0xc4 d.o (0); ccccc aaa (0); ar: \`x' cannot be used on thin archives. (1); " "rcT t.a l.a d.o" "t t.a" "tO t.a" "p t.a c.o a.o" "x t.a"
nest_check " (0);  (0); d - b.o (0); a.o c.o d.o (0); aaa ccccc dd (0); " "rcT t.a l.a d.o" "dvT t.a b.o" "t t.a" "p t.a"
nest_check " (0);  (0); a - d.o (0); m - a.o (0); b.o c.o d.o a.o (0); bb ccccc dd aaa (0); " "rcT t.a l.a" "rvT t.a d.o" "mvT t.a a.o" "t t.a" "p t.a"
nest_check " (0);  (0); ar: Cannot convert existing thin library t.a to normal format (1);  (0); a.o b.o c.o (0); " "rcT t.a l.a" "r t.a d.o" "sT t.a" "t t.a"
nest_check " (0);  (0);  (0); a.o b.o c.o (0); bb (0); " "rcT t.a l.a" "qcT u.a t.a" "t u.a" "p u.a b.o"
nest_check " (0);  (0);  (0); b.o c.o (0); " "rcT t.a l.a" "d l.a a.o" "t t.a"
nest_check " (0);  (0); ar: \`u' modifier ignored since \`D' is the default (see \`U') a - a.o a - b.o a - c.o r - d.o (0); d.o a.o b.o c.o (0); " "rcT t.a d.o" "ruvT t.a l.a d.o" "t t.a"

# An index of odd size is padded with a NUL that its size counts, as GNU ar
# (BFD) writes it. Needs a C compiler for objects with symbols.
if command -v cc >/dev/null 2>&1 && [[ -x $GNU ]]; then
  w=$d/idx; mkdir -p "$w"
  printf 'int fa(void){return 1;}\n' > "$w/a.c"; printf 'int fbb(void){return 2;}\n' > "$w/b.c"
  if ( cd "$w" && cc -c a.c b.c ) 2>/dev/null; then
    for cmd in "rc" "s" "dv"; do
      for a in builtin "$GNU"; do
        rm -f "$w/l.a"; ( cd "$w" && "$GNU" rcS l.a a.o b.o )
        case $cmd in rc) rm -f "$w/l.a"; set -- rc l.a a.o b.o ;; s) set -- s l.a ;; dv) set -- dv l.a b.o ;; esac
        if [[ $a == builtin ]]; then ( cd "$w" && "$BX" -c 'PATH=; ar "$@"' _ "$@" ) >/dev/null
        else ( cd "$w" && "$GNU" "$@" ) >/dev/null; fi
        cp "$w/l.a" "$w/${a##*/}.a"
      done
      cmp -s "$w/builtin.a" "$w/ar.a" && ok "ar $cmd: odd index padded as GNU ar pads it" \
        || no "ar $cmd: index bytes differ from GNU ar"
    done
  fi
fi

# --- A failed write leaves the archive as it was: the archive is written to
# a temporary file in its directory, which replaces it (keeping its mode,
# and its inode when it is reached through a symbolic link or has other
# links) only once complete. ulimit -f stops the write part way, as a full
# disk would; with SIGXFSZ ignored the write fails with EFBIG.
w=$d/fsz; mkdir -p "$w"
python3 -c 'import sys; open(sys.argv[1], "wb").write(b"A" * 20000); open(sys.argv[2], "wb").write(b"N" * 12000)' \
  "$w/big.o" "$w/new.o"
for kind in plain hardlink symlink; do
  rm -f "$w"/*.a "$w"/st?????? "$w/before"
  ( cd "$w" && "$BX" -c 'PATH=; ar rc l.a big.o' )
  tgt=$w/l.a
  case $kind in
    hardlink) ln "$w/l.a" "$w/l2.a" ;;
    symlink) mv "$w/l.a" "$w/real.a"; ln -s real.a "$w/l.a"; tgt=$w/real.a ;;
  esac
  chmod 640 "$tgt"; cp -p "$tgt" "$w/before"; ino=$(stat -c %i "$tgt")
  ( cd "$w" && trap '' XFSZ && ulimit -f 30 && "$BX" -c 'PATH=; ar r l.a new.o' ) >/dev/null 2>"$w/err"; rc=$?
  left=$(cd "$w" && echo st??????)
  [[ $rc == 1 && $left == 'st??????' && $(stat -c %a "$tgt") == 640 ]] && cmp -s "$tgt" "$w/before" \
    && grep -q 'write error' "$w/err" \
    && ok "[$kind] ar r over the file size limit fails; the archive is unchanged, no temporary file" \
    || no "[$kind] limited ar r: rc=$rc left=$left mode=$(stat -c %a "$tgt") err=$(cat "$w/err")"
  ( cd "$w" && "$BX" -c 'PATH=; ar r l.a new.o' ) >/dev/null 2>&1; rc=$?
  got=$(cd "$w" && "$BX" -c 'PATH=; echo $(ar t l.a)')
  keep=yes
  case $kind in
    hardlink) [[ $(stat -c %i "$w/l.a") == "$ino" && $(stat -c %h "$w/l.a") == 2 ]] || keep=no ;;
    symlink) [[ -L $w/l.a && $(stat -c %i "$tgt") == "$ino" ]] || keep=no ;;
  esac
  [[ $rc == 0 && $got == 'big.o new.o' && $(stat -c %a "$tgt") == 640 && $keep == yes ]] \
    && ok "[$kind] ar r then succeeds and keeps the archive's mode and links" \
    || no "[$kind] ar r: rc=$rc members='$got' mode=$(stat -c %a "$tgt") links kept=$keep"
done

# --- A symbolic link whose target does not exist yet: the target is created
# through the link, which stays a link (GNU ar does the same).
w=$d/dangle; mkdir -p "$w"; cp "$d/fsz/big.o" "$w/"
for who in builtin gnu; do
  [[ $who == gnu && ! -x $GNU ]] && continue
  rm -f "$w"/*.a "$w"/st??????
  ln -s real.a "$w/l.a"
  if [[ $who == builtin ]]; then ( cd "$w" && umask 022 && "$BX" -c 'PATH=; ar rc l.a big.o' ) >/dev/null 2>"$w/err"; rc=$?
  else ( cd "$w" && umask 022 && "$GNU" rc l.a big.o ) >/dev/null 2>"$w/err"; rc=$?; fi
  got=$(cd "$w" && "$BX" -c 'PATH=; echo $(ar t real.a)' 2>&1)
  left=$(cd "$w" && echo st??????)
  [[ $rc == 0 && -L $w/l.a && $(readlink "$w/l.a") == real.a && -f $w/real.a && ! -L $w/real.a \
     && $got == big.o && $(stat -c %a "$w/real.a") == 644 && $left == 'st??????' ]] \
    && ok "[$who] ar rc through a dangling symlink creates the target and keeps the link" \
    || no "[$who] dangling symlink: rc=$rc link=$(ls -l "$w/l.a" 2>&1) got='$got' left=$left err=$(cat "$w/err")"
done
rm -f "$w"/*.a; ln -s nodir/real.a "$w/l.a"
( cd "$w" && "$BX" -c 'PATH=; ar rc l.a big.o' ) >/dev/null 2>"$w/err"; rc=$?
left=$(cd "$w" && echo st??????)
[[ $rc == 1 && -L $w/l.a && ! -e $w/nodir && $left == 'st??????' ]] \
  && ok "ar rc through a symlink into a missing directory fails and leaves no temporary file" \
  || no "symlink into missing dir: rc=$rc left=$left err=$(cat "$w/err")"

# --- An archive in a group other than the one a new file would get is
# rewritten in place, so its group (and inode, ACLs, xattrs) are kept. A
# different owner needs root and is not arranged here; the same comparison
# (archive uid/gid against the new temporary file's) covers it.
w=$d/grp; mkdir -p "$w"; cp "$d/fsz/big.o" "$d/fsz/new.o" "$w/"
og=
for g in $(id -G); do [[ $g != "$(id -g)" ]] && { og=$g; break; }; done
if [[ -n $og ]]; then
  ( cd "$w" && "$BX" -c 'PATH=; ar rc l.a big.o' )
  chgrp "$og" "$w/l.a"; chmod 664 "$w/l.a"; ino=$(stat -c %i "$w/l.a")
  ( cd "$w" && "$BX" -c 'PATH=; ar r l.a new.o' ) >/dev/null 2>"$w/err"; rc=$?
  got=$(cd "$w" && "$BX" -c 'PATH=; echo $(ar t l.a)')
  left=$(cd "$w" && echo st??????)
  [[ $rc == 0 && $got == 'big.o new.o' && $(stat -c %g "$w/l.a") == "$og" && $(stat -c %i "$w/l.a") == "$ino" \
     && $(stat -c %a "$w/l.a") == 664 && $left == 'st??????' ]] \
    && ok "ar r on an archive in another group keeps its group and inode" \
    || no "group archive: rc=$rc got='$got' gid=$(stat -c %g "$w/l.a")/$og ino=$(stat -c %i "$w/l.a")/$ino left=$left err=$(cat "$w/err")"
else
  echo "  SKIP  no supplementary group for the group-ownership case"
fi

echo "ar-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
