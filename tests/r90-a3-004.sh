#!/usr/bin/env bash
# r90-a3-004: a "{" that cannot begin an interval expression is an ordinary
# character in a regex: /{/, /{$/, /a{b}/, "a{", /^{/, /x|{/. A valid
# interval such as /^a{2}$/ is still an interval.
set -u
bash=$(readlink -f "${1:?built bash}")
export LC_ALL=C
d=$(mktemp -d /tmp/r90-a3-004.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
pass=0 fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
if ! "$bash" --noprofile --norc -c 'PATH=; [[ $(type -t awk) == builtin ]]'; then
  echo 'SKIP: no awk builtin'; exit 0
fi
cat > "$d/src" <<'SRC'
int main() {
  return 0;
}
if (x) {
a{b}
aa
SRC

# Run PROG on the fixture. stdout in $out, status in $rc.
run() {
  out=$("$bash" --noprofile --norc -c 'PATH=; cd "$1" || exit 1; awk "$2" src' _ "$d" "$1" 2>"$d/err")
  rc=$?
}
expect() {
  local label=$1 want=$2 prog=$3
  run "$prog"
  if [[ $rc == 0 && "$out" == "$want" && ! -s $d/err ]]; then
    ok "$label"
  else
    no "$label rc=$rc"
    printf '    out [%s]\n    want [%s]\n    err [%s]\n' "$out" "$want" "$(cat "$d/err")"
  fi
}

expect 'control: escaped braces \{b\}' 'a{b}' '/\{b\}/'
expect 'control: interval ^a{2}$' 'aa' '/^a{2}$/'
expect 'control: bracket [{]' '3' '/[{]/ { n++ } END { print n }'
expect '/{/ counts opening braces' '3' '/{/ { n++ } END { print n }'
expect '/}/ counts closing braces' '2' '/}/ { n++ } END { print n }'
expect '/{$/ brace at the end of a line' '2' '/{$/ { n++ } END { print n }'
expect '/a{b}/ is not an interval' 'a{b}' '/a{b}/'
expect '/^{/ after an anchor' '' '/^{/'
expect '/(x|{)/ after ( and |' '3' '/(x|{)/ { n++ } END { print n }'
expect 'dynamic regex "a{"' 'a{b}' '$0 ~ "a{"'
expect 'gsub with /{/' 'int main() <' '/main/ { gsub(/{/, "<"); print }'
expect 'match with /{$/' '12' '/main/ { print match($0, /{$/) }'
expect '[]{] bracket then a literal brace' '3' '/[]{]/ { n++ } END { print n }'
expect 'interval after a bracket class' 'aa' '/^[[:alpha:]]{2}$/'

echo "r90-a3-004: $pass passed, $fail failed"
exit $(( fail > 0 ? 1 : 0 ))
