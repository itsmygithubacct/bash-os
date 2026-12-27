#!/bin/bash
# r134-a5-051: NAME --help lists every long option of config/help-longopts
# on a line of its own, with "=" when it needs a value, so that completion
# offers it; and the builtin accepts each of them. grep's own help has them
# all.
set -u
bash=$(readlink -f "${1:?built bash}"); here=$(cd "${0%/*}/.." && pwd)
export LC_ALL=C
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
d=$(mktemp -d /tmp/help-longopts.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1
run() { PATH=/nonexistent "$bash" --noprofile --norc -c "$1" </dev/null 2>&1; }

while IFS=: read -r name options; do
  [[ $name == '#'* || -z $options ]] && continue
  [[ $(run "type -t $name") == builtin ]] || continue
  help=$(run "$name --help") bad=
  for option in $options; do
    line="--${option/%\[=]/[=VALUE]}"; [[ $line == *= ]] && line+=VALUE
    grep -qxF -- "      $line" <<< "$help" || bad+=" $line:not-listed"
    [[ $option == version || $option == help ]] && continue
    accepted=
    for value in x 1 name numeric never existing a:=1; do
      out=$(run "$name --${option/%\[=]/=}$([[ $option == *[]=] ]] && echo $value) --help")
      [[ $out == *@(unrecognized|unrecognised|invalid|unknown|unsupported|illegal)' option'* || $out == *'is unknown'* ]] || { accepted=1; break; }
      [[ $option == *[]=] ]] || break
    done
    [[ $accepted ]] || bad+=" $line:refused"
  done
  [[ -z $bad ]] && ok "$name --help lists the long options" || no "$name:$bad"
done < "$here/config/help-longopts"

help=$(run 'grep --help')
for option in include= exclude= exclude-dir= exclude-from= after-context= \
    before-context= context= max-count= regexp= file= binary-files= \
    directories= devices= label= group-separator= color[=WHEN] ignore-case \
    no-ignore-case extended-regexp fixed-strings perl-regexp line-number \
    files-with-matches files-without-match only-matching with-filename \
    no-filename null null-data recursive dereference-recursive invert-match \
    word-regexp line-regexp count quiet text binary line-buffered version; do
  grep -qE -- "^ +(-[^ ]+,? )*--${option//[/\\[}" <<< "$help" || no "grep --help: --$option"
done
out=$(printf 'one\nTwo\n' | "$bash" --noprofile --norc -c 'grep --line-buffered --binary --no-ignore-case --regexp=o --null-data --count' 2>&1)
[[ $out == 1 ]] && ok 'grep takes the options its help names' || no "grep: $out"
echo "help-longopts: $pass passed, $fail failed"
((fail == 0))
