#!/bin/bash
# r100-a3-003: file names AMR, farbfeld, Apache ORC, and Ruby.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "r100-a3-003: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t file' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "r100-a3-003: SKIP (file is not a builtin)"; exit 0; }
command -v bwrap >/dev/null || { echo "r100-a3-003: SKIP (no bwrap)"; exit 0; }
work=$(mktemp -d "${TMPDIR:-/tmp}/r100-a3-003.XXXXXX")
trap 'rm -rf "$work"' EXIT
printf '#!AMR\n' > "$work/amr"
printf 'farbfeld' > "$work/farb"
printf 'ORC' > "$work/orc"
printf 'ORC\001' > "$work/orc1"
printf 'class Foo\nend\n' > "$work/ruby"
printf 'class Foo\n' > "$work/noruby"
pass=0 fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
inner='PATH=
want(){ got=$(file -b -- "$1"); case $got in $2*) echo "OK $1 $got";; *) echo "BAD $1 got=$got want=$2";; esac; }
want amr "Adaptive Multi-Rate"
want farb "farbfeld image data,"
want orc "Apache ORC"
want orc1 "Apache ORC"
want ruby "Ruby script, ASCII text"
got=$(file -b -- noruby)
case $got in *Ruby*) echo "BAD noruby got=$got";; *) echo "OK noruby $got";; esac'
bwrap --die-with-parent --unshare-user --clearenv \
  --setenv LC_ALL C --setenv HOME /nonexistent \
  --ro-bind / / --tmpfs /usr/lib/file --tmpfs /usr/share/misc \
  --bind "$work" "$work" --chdir "$work" \
  -- "$BX" --noprofile --norc -c "$inner" >"$work/out" 2>"$work/err" || no "file run: $(head -c 200 "$work/err")"
while read -r line; do
  case $line in
    OK*) ok "$line" ;;
    BAD*) no "$line" ;;
  esac
done <"$work/out"
echo "r100-a3-003: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
