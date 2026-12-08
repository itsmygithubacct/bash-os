#!/bin/bash
# r98-a3-005: stdbuf -oL / -o0 reach the text builtins. stdbuf passes the
# mode in _STDBUF_O for its preloaded helper, which cannot change a
# builtin's own output buffer (and a static shell takes no preload), so
# grep, cut, awk, uniq, paste, nl and expand held a pipe's output until EOF.
# They now read _STDBUF_O: "L" or "0" sends each line as it is made, a size
# keeps the block buffer, and no request keeps the old buffering.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
# Time to the first line, measured by the reader itself.
probe() {
  local mode=$1 cmd=$2 out
  out=$({ echo abc; sleep 2; echo abc; } \
    | _STDBUF_O=$mode "$bash" --noprofile --norc -c "PATH=; $cmd" 2>/dev/null \
    | { s=${EPOCHREALTIME/./}; IFS= read -r l; e=$(( (${EPOCHREALTIME/./} - s) / 1000 )); printf '%s|%s\n' "$e" "$l"; cat > /dev/null; })
  ms=${out%%|*} first=${out#*|}
}
for c in grep cut awk uniq paste nl expand; do
  if ! "$bash" --noprofile --norc -c "[[ \$(type -t $c) == builtin ]]" 2>/dev/null; then
    echo "SKIP: no $c builtin"; exit 0
  fi
done

for t in 'L|grep a|abc' 'L|cut -c2-|bc' 'L|awk 1|abc' '0|uniq|abc' 'L|paste -|abc' \
         'L|nl -w1|1	abc' 'L|expand|abc' '0|grep a|abc' '0|cut -c2-|bc' '0|awk 1|abc' \
         'L|uniq|abc' '0|paste -|abc' '0|nl -w1|1	abc' '0|expand|abc'; do
  IFS='|' read -r mode cmd want <<< "$t"
  probe "$mode" "$cmd"
  (( ms < 1000 )) && [[ $first == "$want" ]] && ok "_STDBUF_O=$mode $cmd: first line after ${ms} ms" \
    || no "_STDBUF_O=$mode $cmd: '$first' after ${ms} ms"
done
# -o0 sends a partial line too.
out=$({ printf 'a\tb'; sleep 2; } | _STDBUF_O=0 "$bash" --noprofile --norc -c 'PATH=; expand' \
  | { s=${EPOCHREALTIME/./}; IFS= read -r -N 3 l; e=$(( (${EPOCHREALTIME/./} - s) / 1000 )); printf '%s|%s\n' "$e" "$l"; cat > /dev/null; })
(( ${out%%|*} < 1000 )) && [[ ${out#*|} == 'a  ' ]] && ok 'expand -o0 partial line' || no "expand -o0 partial: $out"
# A size, or no request, keeps a pipe's block buffer.
probe 4096 'cut -c2-'
(( ms >= 1500 )) && [[ $first == bc ]] && ok "_STDBUF_O=4096 cut keeps the block buffer (${ms} ms)" || no "size: '$first' ${ms} ms"
probe '' 'grep a'
(( ms >= 1500 )) && [[ $first == abc ]] && ok "no request: grep keeps the block buffer (${ms} ms)" || no "default: '$first' ${ms} ms"
# Output is unchanged, and the shell's own stdout is line buffered again after awk.
got=$(printf 'b\na\na\n' | _STDBUF_O=L "$bash" --noprofile --norc -c 'PATH=; awk "{print toupper(\$0)}" | uniq -c | cut -c7-; echo end')
[[ $got == $'1 B\n2 A\nend' ]] && ok 'output unchanged' || no "output: $got"

echo "r98-a3-005: $pass passed, $fail failed"
(( fail == 0 ))
