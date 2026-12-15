#!/bin/bash
# r98-a3-004: bc answers each line as it arrives on a pipe. bc kept its
# answers in its output buffer until standard input reached end of file
# unless stdin was a terminal, so `coproc bc` and FIFO calculators waited
# forever. bc now hands every completed answer to stdout before a read of
# standard input that may block. Input already buffered is still parsed
# without a flush, so batch output stays block-written.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d "${TMPDIR:-/tmp}/r98-a3-004.XXXXXX") || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
SH() { "$bash" --noprofile --norc -c "PATH=; $1" sh "${@:2}"; }
if ! "$bash" --noprofile --norc -c '[[ $(type -t bc) == builtin ]]' 2>/dev/null; then
  echo 'SKIP: no bc builtin'; exit 0
fi
cd "$d" || exit 1

# A live pipe: the first answer arrives while the writer still holds it open.
got=$( { echo '2^10'; sleep 3; echo quit; } | SH 'bc -l' | { SECONDS=0; IFS= read -r l; echo "$l $SECONDS"; cat > /dev/null; } )
[[ $got == '1024 '[012] ]] && ok "pipe answer before EOF ($got)" || no "pipe: $got"

# The same with -i.
got=$( { echo '3*7'; sleep 3; echo quit; } | SH 'bc -i' | { SECONDS=0; IFS= read -r l; echo "$l $SECONDS"; cat > /dev/null; } )
[[ $got == '21 '[012] ]] && ok "bc -i pipe answer before EOF ($got)" || no "-i pipe: $got"

# coproc dialogue: several questions, each answered before the next.
got=$(SH 'coproc B { bc -l; }
  out=
  for q in "scale=3; 1/3" "2+2" "x=5; x*x"; do
    echo "$q" >&"${B[1]}"
    r=; read -t 3 -r r <&"${B[0]}" || r="timeout:$?"
    out+="$r,"
  done
  echo quit >&"${B[1]}"; exec {B[1]}>&-; wait
  echo "$out"')
[[ $got == '.333,4,25,' ]] && ok 'coproc bc dialogue' || no "coproc: $got"

# read() prompts reach the reader before bc blocks on the next line.
got=$( { echo 'print "n? "; x = read(); x * 2'; sleep 2; echo 21; sleep 3; echo quit; } \
  | SH 'bc' | { SECONDS=0; IFS= read -r -d '?' p; e=$SECONDS; IFS= read -r a; cat > /dev/null; echo "$p? $e"; } )
[[ $got == 'n? '[01] ]] && ok "prompt before read() blocks ($got)" || no "read(): $got"

# A FIFO with a held-open writer.
mkfifo f
exec 7<>f
SH 'bc' < f > ans 2>&1 &
bcpid=$!
echo '6*7' >&7
r=
for _ in $(seq 30); do r=$(cat ans); [[ -n $r ]] && break; sleep 0.1; done
[[ $r == 42 ]] && ok 'FIFO answer while the writer stays open' || no "FIFO: '$r'"
echo quit >&7; exec 7>&-
wait "$bcpid"

# Batch input is unchanged.
seq 1 2000 | sed 's/$/^2/' > sq
[[ $(SH 'bc' < sq | tail -n 1) == 4000000 && $(SH 'bc' < sq | wc -l) -eq 2000 ]] \
  && ok 'batch file input' || no 'batch file'
[[ $(cat sq | SH 'bc' | md5sum) == $(SH 'bc' < sq | md5sum) ]] && ok 'batch pipe equals file' || no 'batch pipe'
[[ $(printf '1+\\\n2\n' | SH 'bc' 2>&1) == 3 ]] && ok 'backslash-newline continuation' || no 'continuation'
# Interleaving of answers and diagnostics follows the input order.
[[ $(printf '1\n)\n2\n' | SH 'bc' 2>&1 | tr '\n' ' ') == '1 (standard_in) 2: syntax error 2 ' ]] \
  && ok 'answers and errors in input order' || no "order: $(printf '1\n)\n2\n' | SH 'bc' 2>&1 | tr '\n' ' ')"

echo "r98-a3-004: $pass passed, $fail failed"
(( fail == 0 ))
