#!/usr/bin/env bash
# tests/less-no-lessopen.sh [BINARY] — less -L / --no-lessopen ignore LESSOPEN
# (r90-a2-004), and the setting does not carry into the next less.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
printf '#!/bin/sh\necho "filtered: $1"\n' > "$d/lo.sh"; chmod +x "$d/lo.sh"
printf '#!/bin/sh\nprintf "%%s\\n" "%s/alt.txt"\n' "$d" > "$d/lo-file.sh"; chmod +x "$d/lo-file.sh"
echo 'raw contents' > "$d/one.txt"
echo 'piped' > "$d/pipe.txt"
echo 'replacement' > "$d/alt.txt"
L(){ (cd "$d" && env -i LESSOPEN="$1" "$BX" --noprofile --norc -c "${@:2}" </dev/null 2>&1); }

check(){ local want=$1 lo=$2 cmd=$3 out
  out=$(L "$lo" "$cmd")
  [[ $out == "$want" ]] && ok "$lo: $cmd" || no "$lo: $cmd -> '$out' (want '$want')"
}
check 'filtered: one.txt' '|./lo.sh %s' 'PATH=; less one.txt'
check 'raw contents'      '|./lo.sh %s' 'PATH=; less -L one.txt'
check 'raw contents'      '|./lo.sh %s' 'PATH=; less --no-lessopen one.txt'
check 'raw contents'      '|./lo.sh %s' 'PATH=; LESS=L less one.txt'
check 'filtered: one.txt' '|./lo.sh %s' 'PATH=; LESS=L less -+L one.txt'
check 'replacement'       './lo-file.sh %s' 'PATH=; less one.txt'
check 'raw contents'      './lo-file.sh %s' 'PATH=; less -L one.txt'
check $'raw contents\nfiltered: one.txt' '|./lo.sh %s' 'PATH=; less -L one.txt; less one.txt'

# "-" ahead of the command: standard input is filtered too, as Debian's zless
# and xzless need. Expected results are those of less 668.
printf '#!/bin/sh\ncase $1 in -) echo in:; cat;; esac; echo "got $1"; exit 3\n' > "$d/in.sh"; chmod +x "$d/in.sh"
check $'in:\npiped\ngot -' '|-./in.sh %s'  'PATH=; less < pipe.txt'
check $'in:\npiped\ngot -' '||-./in.sh %s' 'PATH=; less - < pipe.txt'
check 'piped'              '|./in.sh %s'   'PATH=; less < pipe.txt'
check 'piped'              '||-./in.sh %s' 'PATH=; less -L < pipe.txt'
check $'got one.txt\nInput preprocessor failed (status 3)' '||-./in.sh %s' 'PATH=; less --show-preproc-errors one.txt'
check 'raw contents'       '||exit 1; : %s' 'PATH=; less one.txt'
check ''                   '||: %s'        'PATH=; less one.txt'
check 'nofile: No such file or directory' 'echo nofile; : %s' 'PATH=; less one.txt'

echo "less-no-lessopen: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
