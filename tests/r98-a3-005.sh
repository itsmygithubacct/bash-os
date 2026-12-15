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
err=$(mktemp) || exit 1
tr=$(mktemp) || exit 1
trap 'rm -f "$err" "$tr"' EXIT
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
# So does awk's printf, and unexpand reading a pipe (through the shell's
# stdout, which would hold a partial line).
out=$({ echo x; sleep 2; echo y; } | _STDBUF_O=0 "$bash" --noprofile --norc -c 'PATH=; awk "{ printf \"%s\", \$0 }"' \
  | { s=${EPOCHREALTIME/./}; IFS= read -r -N 1 l; e=$(( (${EPOCHREALTIME/./} - s) / 1000 )); printf '%s|%s\n' "$e" "$l"; cat > /dev/null; })
(( ${out%%|*} < 1000 )) && [[ ${out#*|} == x ]] && ok 'awk -o0 partial line' || no "awk -o0 partial: $out"
if "$bash" --noprofile --norc -c '[[ $(type -t unexpand) == builtin ]]' 2>/dev/null; then
  out=$({ printf 'a  b'; sleep 2; } | _STDBUF_O=0 "$bash" --noprofile --norc -c 'PATH=; unexpand' \
    | { s=${EPOCHREALTIME/./}; IFS= read -r -N 4 l; e=$(( (${EPOCHREALTIME/./} - s) / 1000 )); printf '%s|%s\n' "$e" "$l"; cat > /dev/null; })
  (( ${out%%|*} < 1000 )) && [[ ${out#*|} == 'a  b' ]] && ok 'unexpand -o0 partial line from a pipe' || no "unexpand -o0 partial: $out"
fi
# A size, or no request, keeps a pipe's block buffer.
probe 4096 'cut -c2-'
(( ms >= 1500 )) && [[ $first == bc ]] && ok "_STDBUF_O=4096 cut keeps the block buffer (${ms} ms)" || no "size: '$first' ${ms} ms"
probe '' 'grep a'
(( ms >= 1500 )) && [[ $first == abc ]] && ok "no request: grep keeps the block buffer (${ms} ms)" || no "default: '$first' ${ms} ms"
# Output is unchanged, and the shell's own stdout is line buffered again after awk.
got=$(printf 'b\na\na\n' | _STDBUF_O=L "$bash" --noprofile --norc -c 'PATH=; awk "{print toupper(\$0)}" | uniq -c | cut -c7-; echo end')
[[ $got == $'1 B\n2 A\nend' ]] && ok 'output unchanged' || no "output: $got"

# awk under -o0 leaves the shell's own stdout as it found it. Dropping the
# buffer (setvbuf _IONBF) is not undone by restoring line buffering on glibc
# or musl, and a later awk in the same shell then wrote each byte at once
# instead of buffering a pipe's output until EOF.
# (The first bytes are timed, not the first line: glibc's leftover one-byte
# buffer holds back each newline.)
out=$({ echo abc; sleep 2; echo abc; } \
  | env -u _STDBUF_O "$bash" --noprofile --norc -c "PATH=; _STDBUF_O=0 awk 'BEGIN { printf \"\" }'; awk 1" \
  | { s=${EPOCHREALTIME/./}; IFS= read -r -N 3 l; e=$(( (${EPOCHREALTIME/./} - s) / 1000 )); printf '%s|%s\n' "$e" "$l"; cat > /dev/null; })
(( ${out%%|*} >= 1500 )) && [[ ${out#*|} == abc ]] && ok "after _STDBUF_O=0 awk, awk keeps the block buffer (${out%%|*} ms)" \
  || no "after _STDBUF_O=0 awk, awk sent '${out#*|}' after ${out%%|*} ms"
# Where strace works, count the write(2)s exactly: the echo is one write, as
# it is with no _STDBUF_O.
if command -v strace > /dev/null 2>&1 && strace -o /dev/null true 2>/dev/null; then
  for pre in '' '_STDBUF_O=0' '_STDBUF_O=L'; do
    strace -e trace=write,writev -o "$tr" "$bash" --noprofile --norc \
      -c "PATH=; $pre awk 'BEGIN { print 1 }'; echo hello world; printf '%s\\n' abc def" > /dev/null 2>&1
    n=$(LC_ALL=C command grep -cE '^writev?\(1,' "$tr")
    [[ $n == 4 ]] && ok "${pre:-no request}: awk, echo, printf take 4 writes" \
      || no "${pre:-no request}: awk, echo, printf took $n writes"
  done
else
  echo "  (strace unavailable: exact write counts not checked)"
fi

# With SIGPIPE ignored, a failed write ends the builtin at once under -oL and
# -o0, as with no request, instead of reading an unbounded input to its end
# (expand under -oL ignored the error until EOF).
if command -v timeout > /dev/null 2>&1; then
  for m in L 0; do
    for cmd in expand 'cut -c1-' 'awk 1' 'grep 1' uniq 'paste -' nl; do
      res=$( (
        trap '' PIPE
        s=${EPOCHREALTIME/./}
        "$bash" --noprofile --norc -c 'i=0; while echo "$i"; do i=$((i + 1)); done' 2>/dev/null \
          | _STDBUF_O=$m timeout 10 "$bash" --noprofile --norc -c "PATH=; $cmd" 2>"$err" \
          | head -n 1 > /dev/null
        st=${PIPESTATUS[1]}
        echo "$st $(( (${EPOCHREALTIME/./} - s) / 1000 ))"
      ) )
      st=${res% *} t=${res#* }
      if (( st != 0 && st != 124 && t < 5000 )) && command grep -q 'Broken pipe' "$err"; then
        ok "_STDBUF_O=$m $cmd stops on a closed pipe with SIGPIPE ignored (status $st, ${t} ms)"
      else
        no "_STDBUF_O=$m $cmd with SIGPIPE ignored: status $st after ${t} ms: $(head -c 200 "$err")"
      fi
    done
  done
else
  echo "  (timeout unavailable: closed-pipe checks skipped)"
fi

echo "r98-a3-005: $pass passed, $fail failed"
(( fail == 0 ))
