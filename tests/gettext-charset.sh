#!/usr/bin/env bash
# tests/gettext-charset.sh [BINARY]
# r98-a5-005: a catalog whose header declares a legacy charset
# (Content-Type: text/plain; charset=ISO-8859-1) was printed by bashgettext
# and $"..." as the catalog holds it, so a UTF-8 terminal got raw Latin-1
# bytes. GNU gettext converts the translation from the catalog's charset to
# the locale's codeset; bashgettext does the same with the C library's iconv.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "gettext-charset: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t bashgettext' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "gettext-charset: SKIP (bashgettext is not a builtin)"; exit 0; }

mkdir -p "$HERE/build"
work=$(mktemp -d "$HERE/build/.gettext-charset.XXXXXX")
trap 'rm -rf "$work"' EXIT
pass=0 fail=0
ok() { echo "ok - $1"; pass=$((pass + 1)); }
no() { echo "not ok - $1"; fail=$((fail + 1)); }
is() { if [[ $2 == "$3" ]]; then ok "$1"; else no "$1"; printf '  got:  %q\n  want: %q\n' "$2" "$3"; fi; }

# mo_write FILE KEY VALUE...: a little-endian .mo file, keys sorted as
# msgfmt sorts them. Keys and values are raw bytes; "\0" written as the two
# characters \0 separates plural forms.
mo_write() {
  local f=$1 i n pos
  shift
  local -a k=() v=() order=()
  while (($#)); do k+=("$1") v+=("$2"); shift 2; done
  n=${#k[@]}
  mapfile -t order < <(for i in "${!k[@]}"; do printf '%s\t%s\n' "${k[i]}" "$i"; done \
    | LC_ALL=C sort -t $'\t' -k1,1 | cut -f2)
  u32() { printf "\\x$(printf %02x $(($1 & 255)))\\x$(printf %02x $(($1 >> 8 & 255)))\\x$(printf %02x $(($1 >> 16 & 255)))\\x$(printf %02x $(($1 >> 24 & 255)))"; }
  len() { local LC_ALL=C s=${1//\\0/x}; echo ${#s}; }
  {
    u32 $((0x950412de)); u32 0; u32 "$n"; u32 28; u32 $((28 + 8 * n)); u32 0; u32 0
    pos=$((28 + 16 * n))
    for i in "${order[@]}"; do u32 "$(len "${k[i]}")"; u32 "$pos"; pos=$((pos + $(len "${k[i]}") + 1)); done
    for i in "${order[@]}"; do u32 "$(len "${v[i]}")"; u32 "$pos"; pos=$((pos + $(len "${v[i]}") + 1)); done
    for i in "${order[@]}"; do printf '%s\0' "${k[i]//\\0/$'\001'}" | tr '\001' '\000'; done
    for i in "${order[@]}"; do printf '%s\0' "${v[i]//\\0/$'\001'}" | tr '\001' '\000'; done
  } > "$f"
}
ct() { printf 'Content-Type: text/plain; charset=%s\nPlural-Forms: nplurals=2; plural=(n != 1);\n' "$1"; }

L=$work/loc
for d in fr ru utf none ph unk asc de; do mkdir -p "$L/$d/LC_MESSAGES"; done
mo_write "$L/fr/LC_MESSAGES/t.mo" '' "$(ct ISO-8859-1)" 'Hello' $'Bonjour \xe9' \
  '%d file\0%d files' $'%d fichier \xe0\\0%d fichiers \xe0'
mo_write "$L/ru/LC_MESSAGES/t.mo" '' "$(ct KOI8-R)" 'Hello' $'\xf0\xd2\xc9\xd7\xc5\xd4'
mo_write "$L/utf/LC_MESSAGES/t.mo" '' "$(ct UTF-8)" 'Hello' 'Grüße'
mo_write "$L/none/LC_MESSAGES/t.mo" '' 'Project-Id-Version: x' 'Hello' $'raw \xe9'
mo_write "$L/ph/LC_MESSAGES/t.mo" '' "$(ct CHARSET)" 'Hello' $'raw \xe9'
mo_write "$L/unk/LC_MESSAGES/t.mo" '' "$(ct X-NO-SUCH-CHARSET)" 'Hello' $'raw \xe9'
mo_write "$L/asc/LC_MESSAGES/t.mo" '' "$(ct ASCII)" 'Hello' $'bad \xe9'
mo_write "$L/de/LC_MESSAGES/t.mo" '' "$(ct UTF-8)" 'Hello' 'Hallo'

run() {
  env -i PATH=/nonexistent TEXTDOMAINDIR="$L" TEXTDOMAIN=t LANG=en_US.UTF-8 "$@" 2>&1 | od -An -c | tr -s ' \n' ' '
}
cs() { printf '%s' "$*" | od -An -c | tr -s ' \n' ' '; }

is 'ISO-8859-1 catalog: bashgettext prints UTF-8' \
  "$(run LANGUAGE=fr "$BX" -c 'bashgettext t Hello')" "$(cs 'Bonjour é')"
is 'ISO-8859-1 catalog: $"..." prints UTF-8' \
  "$(run LANGUAGE=fr "$BX" -c 'printf %s $"Hello"')" "$(cs 'Bonjour é')"
is 'ISO-8859-1 catalog: -v VAR and the plural forms are converted' \
  "$(run LANGUAGE=fr "$BX" -c 'bashgettext -v x t Hello; printf "%s|" "$x"; bashgettext t "%d file" "%d files" 1; printf "|"; bashgettext t "%d file" "%d files" 2')" \
  "$(cs 'Bonjour é|%d fichier à|%d fichiers à')"
is 'KOI8-R catalog prints UTF-8 Cyrillic' \
  "$(run LANGUAGE=ru "$BX" -c 'bashgettext t Hello')" "$(cs 'Привет')"
is 'a UTF-8 catalog is printed as it is' \
  "$(run LANGUAGE=utf "$BX" -c 'bashgettext t Hello')" "$(cs 'Grüße')"
is 'no charset, the CHARSET placeholder or an unknown charset: bytes as they are' \
  "$(run LANGUAGE=none "$BX" -c 'bashgettext t Hello'; run LANGUAGE=ph "$BX" -c 'bashgettext t Hello'; run LANGUAGE=unk "$BX" -c 'bashgettext t Hello')" \
  "$(cs $'raw \xe9')$(cs $'raw \xe9')$(cs $'raw \xe9')"
is 'a translation that does not convert skips the catalog, as GNU does' \
  "$(run LANGUAGE=asc:de "$BX" -c 'bashgettext t Hello')" "$(cs 'Hallo')"

echo "gettext-charset: $pass passed, $fail failed"
((fail == 0))
