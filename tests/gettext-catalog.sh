#!/usr/bin/env bash
# tests/gettext-catalog.sh [BINARY]
# r97-a5-004: a script that ships its own .mo catalog (TEXTDOMAIN,
# TEXTDOMAINDIR) and a user who picks languages with LANGUAGE
# (LANG=en_US.UTF-8 LANGUAGE=de) got no translation from $"..." on musl,
# whose dgettext ignores LANGUAGE. The bashgettext builtin looks messages up
# as GNU gettext does, and $"..." uses it. Private catalogs are written by a
# small .mo writer below; malformed ones must be skipped, not trusted.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "gettext-catalog: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t bashgettext' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "gettext-catalog: SKIP (bashgettext is not a builtin)"; exit 0; }

# The message locale: en_US.UTF-8, or another installed one. Without any there
# is nothing to translate, as in GNU gettext.
EN=
for l in en_US.UTF-8 $(locale -a 2>/dev/null | grep -vE '^(C|POSIX)([.@]|$)'); do
  [[ -n $(LC_ALL=$l "$BX" --norc -c : 2>&1) ]] || { EN=$l; break; }
done
[[ -n $EN ]] || { echo "gettext-catalog: SKIP (no locale but C installed)"; exit 0; }

mkdir -p "$HERE/build"
work=$(mktemp -d "$HERE/build/.gettext-catalog.XXXXXX")
trap 'rm -rf "$work"' EXIT
pass=0 fail=0
ok() { echo "ok - $1"; pass=$((pass + 1)); }
no() { echo "not ok - $1"; fail=$((fail + 1)); }
is() { if [[ $2 == "$3" ]]; then ok "$1"; else no "$1"; printf '  got:  %q\n  want: %q\n' "$2" "$3"; fi; }

# mo_write FILE SWAP KEY VALUE...: a .mo file, little-endian (SWAP=0) or
# big-endian (SWAP=1), keys sorted as msgfmt sorts them. "\0" in a key or
# value stands for the NUL between plural forms.
mo_write() {
  local f=$1 sw=$2 i n pos
  shift 2
  local -a k=() v=() order=()
  while (($#)); do k+=("$1") v+=("$2"); shift 2; done
  n=${#k[@]}
  mapfile -t order < <(for i in "${!k[@]}"; do printf '%s\t%s\n' "${k[i]}" "$i"; done \
    | LC_ALL=C sort -t $'\t' -k1,1 | cut -f2)
  u32() {
    local b=($(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24 & 255)))
    ((sw)) && b=("${b[3]}" "${b[2]}" "${b[1]}" "${b[0]}")
    printf "$(printf '\\x%02x' "${b[@]}")"
  }
  len() { local LC_ALL=C s=${1//\\0/x}; echo ${#s}; }
  {
    u32 $((0x950412de)); u32 0; u32 "$n"; u32 28; u32 $((28 + 8 * n)); u32 0; u32 0
    pos=$((28 + 16 * n))
    for i in "${order[@]}"; do u32 "$(len "${k[i]}")"; u32 "$pos"; pos=$((pos + $(len "${k[i]}") + 1)); done
    for i in "${order[@]}"; do u32 "$(len "${v[i]}")"; u32 "$pos"; pos=$((pos + $(len "${v[i]}") + 1)); done
    for i in "${order[@]}"; do printf '%b\0' "${k[i]//\\0/\\0000}"; done
    for i in "${order[@]}"; do printf '%b\0' "${v[i]//\\0/\\0000}"; done
  } > "$f"
}

L=$work/loc
for d in de pt_BR fr pl xx yy zz big; do mkdir -p "$L/$d/LC_MESSAGES"; done
H2=$'Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n'
mo_write "$L/de/LC_MESSAGES/t.mo" 0 '' "$H2" 'Hello' 'Hallo Welt' \
  '%d file\0%d files' '%d Datei\0%d Dateien' $'menu\004Open' 'Oeffnen'
mo_write "$L/pt_BR/LC_MESSAGES/t.mo" 0 '' "$H2" 'Hello' 'Ola'
mo_write "$L/fr/LC_MESSAGES/t.mo" 0 '' "$H2" 'Bye' 'Salut'
mo_write "$L/big/LC_MESSAGES/t.mo" 1 '' "$H2" 'Hello' 'Hallo (BE)'
mo_write "$L/pl/LC_MESSAGES/t.mo" 0 '' \
  $'Plural-Forms: nplurals=3; plural=(n==1 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);\n' \
  '%d file\0%d files' '%d plik\0%d pliki\0%d plikow'
# Unusable catalogs: no magic number; a translation table past the end; a
# string whose length runs past the end; a plural rule that divides by zero.
printf 'not a catalog at all, just some text\n' > "$L/xx/LC_MESSAGES/t.mo"
cp "$L/de/LC_MESSAGES/t.mo" "$L/yy/LC_MESSAGES/t.mo"
printf '\xff\xff\xff\x7f' | dd of="$L/yy/LC_MESSAGES/t.mo" bs=1 seek=16 conv=notrunc status=none
mo_write "$L/zz/LC_MESSAGES/t.mo" 0 '' $'Plural-Forms: nplurals=2; plural=n/0;\n' \
  '%d file\0%d files' '%d zz-one\0%d zz-many' 'Hello' 'zz-hello'
mkdir -p "$L/ffo/LC_MESSAGES" && mkfifo "$L/ffo/LC_MESSAGES/t.mo"

TIMEOUT=$(command -v timeout) || { echo "gettext-catalog: SKIP (no timeout command)"; exit 0; }
run() {
  env -i PATH=/nonexistent TEXTDOMAINDIR="$L" TEXTDOMAIN=t LANG="$EN" "$@" 2>&1
  printf '[%s]' "$?"
}

is 'LANGUAGE=de with LANG set: builtin and $"..."' \
  "$(run LANGUAGE=de "$BX" -c 'bashgettext t Hello; echo; echo $"Hello"')" $'Hallo Welt\nHallo Welt\n[0]'
is 'plural forms by COUNT, -v VAR, -c CONTEXT' \
  "$(run LANGUAGE=de "$BX" -c 'bashgettext t "%d file" "%d files" 3; echo; bashgettext t "%d file" "%d files" 1; echo; bashgettext -v x t Hello && echo "$x"; bashgettext -c menu t Open')" \
  $'%d Dateien\n%d Datei\nHallo Welt\nOeffnen[0]'
is 'no translation: status 1, nothing printed, VAR untouched' \
  "$(run LANGUAGE=de "$BX" -c 'x=keep; bashgettext -v x t Nope; echo "$? $x"; bashgettext -c other t Hello; echo $?')" $'1 keep\n1\n[0]'
is 'LANGUAGE list: languages without the message or catalog fall through' \
  "$(run LANGUAGE=es:fr:xx:yy:de "$BX" -c 'bashgettext t Hello')" 'Hallo Welt[0]'
is 'C, POSIX and C.UTF-8 translate nothing; LANGUAGE entry C stops the search' \
  "$(run LANGUAGE=de LANG=C.UTF-8 "$BX" -c 'echo $"Hello"'; run LANGUAGE=de LC_ALL=POSIX "$BX" -c 'bashgettext t Hello'; run LANGUAGE=fr:C:de "$BX" -c 'bashgettext t Hello')" \
  $'Hello\n[0][1][1]'
is 'language name variants: pt_BR.UTF-8@x finds pt_BR, de_AT.utf8 finds de' \
  "$(run LANGUAGE=pt_BR.UTF-8@x "$BX" -c 'bashgettext t Hello'; run LANGUAGE=de_AT.utf8 "$BX" -c 'echo $"Hello"')" \
  $'Ola[0]Hallo Welt\n[0]'
# r134-a4-008: setlocale (LC_ALL, "") fails when any category names a locale
# that is not installed, and a program then stays in the C locale. The shell
# sets each category by itself, so $"..." depends on the message locale only.
if [[ -n $(LC_ALL=xx_YY.UTF-8 "$BX" --norc -c : 2>&1) ]]; then
  is 'a locale that is not installed translates nothing' \
    "$(run LANG=xx_YY.UTF-8 "$BX" -c 'bashgettext t Hello'; run LANG=xx_YY.UTF-8 LANGUAGE=de "$BX" -c 'bashgettext t Hello; echo $"Hello"'; run LC_PAPER=xx_YY LANGUAGE=de "$BX" -c 'bashgettext t Hello')" \
    $'[1]Hello\n[0][1]'
  is 'bash $"..." needs the message locale only' \
    "$(run LC_TIME=xx_YY LANGUAGE=de "$BX" -c 'echo $"Hello"'; run LANG=xx_YY LC_MESSAGES="$EN" LANGUAGE=de "$BX" -c 'echo $"Hello"')" \
    $'Hallo Welt\n[0]Hello\n[0]'
fi
is 'big-endian catalog' \
  "$(run LANGUAGE=big "$BX" -c 'bashgettext t Hello')" 'Hallo (BE)[0]'
is 'three-form Plural-Forms rule; COUNT that is not a number counts as 99' \
  "$(run LANGUAGE=pl "$BX" -c 'for c in 1 3 5 22 112 x; do bashgettext t "%d file" "%d files" $c; echo; done')" \
  $'%d plik\n%d pliki\n%d plikow\n%d pliki\n%d plikow\n%d plikow\n[0]'
is 'invalid catalogs are skipped; a dividing-by-zero rule picks the first form' \
  "$(run LANGUAGE=xx "$BX" -c 'bashgettext t Hello'; run LANGUAGE=yy "$BX" -c 'bashgettext t Hello'; run LANGUAGE=zz "$BX" -c 'bashgettext t "%d file" "%d files" 5')" \
  '[1][1]%d zz-one[0]'
is 'a FIFO in place of a catalog is not opened' \
  "$(run LANGUAGE=ffo "$TIMEOUT" 10 "$BX" -c 'bashgettext t Hello')" '[1]'
is 'a LANGUAGE entry or domain with a slash or leading dot is not a path' \
  "$(run LANGUAGE=../loc/de "$BX" -c 'bashgettext t Hello'; run LANGUAGE=de "$BX" -c 'bashgettext ../de/LC_MESSAGES/t Hello')" '[1][1]'
is 'usage errors: status 2' \
  "$(run "$BX" -c 'bashgettext t 2>/dev/null; echo $?; bashgettext t a b 2>/dev/null; echo $?; bashgettext -v 1x t a 2>/dev/null; echo $?')" \
  $'2\n2\n2\n[0]'

# Review follow-up. -v on a readonly or noassign VAR fails as printf -v
# does, and -v on a special variable takes effect (TEXTDOMAIN here).
mo_write "$L/de/LC_MESSAGES/t2.mo" 0 '' "$H2" 'Hello' 'Hallo aus t2'
mo_write "$L/fr/LC_MESSAGES/t.mo" 0 '' "$H2" 'Bye' 'Salut' 'dom' 't2'
is '-v VAR: readonly or noassign VAR is status 1, a special VAR takes effect' \
  "$(run LANGUAGE=de "$BX" -c 'readonly R=old; bashgettext -v R t Hello 2>/dev/null; echo "$? $R"; bashgettext -v GROUPS t Hello; echo $?')$(run LANGUAGE=fr:de "$BX" -c $'bashgettext -v TEXTDOMAIN t dom; echo "$? $TEXTDOMAIN"\necho $"Hello"')" \
  $'1 old\n1\n[0]0 t2\nHallo aus t2\n[0]'
# Depth counts only real nesting: parentheses, ?: branches and '!'.
mkdir -p "$L/nest/LC_MESSAGES" "$L/deep/LC_MESSAGES" "$L/bang/LC_MESSAGES"
F3=('%d file\0%d files' 'f0\0f1\0f2')
mo_write "$L/nest/LC_MESSAGES/t.mo" 0 '' $'Plural-Forms: nplurals=3; plural=(((((((n%3)))))));\n' "${F3[@]}"
mo_write "$L/deep/LC_MESSAGES/t.mo" 0 '' \
  "Plural-Forms: nplurals=3; plural=$(printf '(%.0s' {1..40})n%3$(printf ')%.0s' {1..40});"$'\n' "${F3[@]}"
mo_write "$L/bang/LC_MESSAGES/t.mo" 0 '' \
  "Plural-Forms: nplurals=3; plural=($(printf '!%.0s' {1..90})n) + 1;"$'\n' "${F3[@]}"
ng() { printf '%s' "$(run LANGUAGE=$1 "$BX" -c 'for c in 0 1 2 5; do bashgettext t "%d file" "%d files" $c; echo -n " "; done')"; }
is 'seven and forty nested parentheses, and 90 nested ! evaluate' \
  "$(ng nest; ng deep; ng bang)" 'f0 f1 f2 f2 [0]f0 f1 f2 f2 [0]f1 f2 f2 f2 [0]'
# As GNU: plural= before nplurals=, a rule that does not parse uses n != 1,
# an index past the forms the translation holds selects the first form,
# and a rule longer than 512 bytes is still read.
mkdir -p "$L/rev/LC_MESSAGES" "$L/bad/LC_MESSAGES" "$L/few/LC_MESSAGES" "$L/long/LC_MESSAGES"
F2=('%d file\0%d files' 'one\0two')
mo_write "$L/rev/LC_MESSAGES/t.mo" 0 '' $'Plural-Forms: plural=n==1 ? 1 : 0; nplurals=2;\n' "${F2[@]}"
mo_write "$L/bad/LC_MESSAGES/t.mo" 0 '' $'Plural-Forms: nplurals=2; plural=n==1 ? 1 : ;\n' "${F2[@]}"
mo_write "$L/few/LC_MESSAGES/t.mo" 0 '' $'Plural-Forms: nplurals=3; plural=n==1 ? 0 : n==2 ? 1 : 2;\n' "${F2[@]}"
mo_write "$L/long/LC_MESSAGES/t.mo" 0 '' \
  "Plural-Forms: nplurals=2; plural=$(printf ' %.0s' {1..600})n==1 ? 1 : 0;"$'\n' "${F2[@]}"
ng2() { printf '%s' "$(run LANGUAGE=$1 "$BX" -c 'for c in 0 1 2; do bashgettext t "%d file" "%d files" $c; echo -n " "; done')"; }
is 'Plural-Forms in either order, a bad rule, too few forms, a long rule' \
  "$(ng2 rev; ng2 bad; ng2 few; ng2 long)" 'one two one [0]two one two [0]one one two [0]one two one [0]'
# A SIGINT during a long lookup ends it between catalog files. Five sparse
# 16 MiB catalogs without the message, cycled through 2000 LANGUAGE
# entries, make the lookup read each catalog again for every entry (about
# 2 s before the fix). Only an interactive shell turns SIGINT into an
# interrupt; stderr is not a terminal, so it does not take the terminal.
for d in a b c d e; do
  mkdir -p "$L/$d/LC_MESSAGES"
  mo_write "$L/$d/LC_MESSAGES/t.mo" 0 'Other' 'Autre'
  truncate -s 16M "$L/$d/LC_MESSAGES/t.mo" 2>/dev/null \
    || dd if=/dev/null of="$L/$d/LC_MESSAGES/t.mo" bs=1 seek=16M status=none
done
LL=
for i in {1..400}; do LL+=a:b:c:d:e:; done
# A shell started with SIGINT ignored (a background job) passes that on.
sigign=$(sed -n 's/^SigIgn:[[:space:]]*//p' /proc/$BASHPID/status 2>/dev/null)
if [[ $sigign =~ ^[0-9a-fA-F]+$ ]] && ((16#$sigign & 2)); then
  ok "SIGINT interrupts a lookup between catalogs # SKIP SIGINT is ignored here"
else
  t0=$(date +%s%N)
  got=$(env -i PATH=/nonexistent TEXTDOMAINDIR="$L" LANG="$EN" LANGUAGE="$LL" \
    "$TIMEOUT" -s INT 0.3 "$BX" --norc -i -c 'bashgettext t Nope; echo finished' </dev/null 2>/dev/null)
  st=$?
  t1=$(date +%s%N)
  el=$(((t1 - t0) / 1000000))
  # timeout reports 124 once it has sent the signal; "finished" must not
  # appear, and the shell must stop well before the lookup would end.
  if [[ $st == 124 && -z $got ]] && ((el < 1300)); then ok "SIGINT interrupts a lookup between catalogs (${el} ms)"
  else no "SIGINT interrupts a lookup between catalogs"; printf '  got: %q status %s after %s ms\n' "$got" "$st" "$el"; fi
fi

echo "gettext-catalog: $pass passed, $fail failed"
((fail == 0))
