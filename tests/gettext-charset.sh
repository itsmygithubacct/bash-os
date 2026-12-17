#!/usr/bin/env bash
# tests/gettext-charset.sh [BINARY]
# r98-a5-005: a catalog whose header declares a legacy charset
# (Content-Type: text/plain; charset=ISO-8859-1) was printed by bashgettext
# and $"..." as the catalog holds it, so a UTF-8 terminal got raw Latin-1
# bytes. GNU gettext converts the translation from the catalog's charset to
# the locale's codeset; bashgettext does the same with the C library's iconv.
# As with glibc's gettext, a catalog whose charset iconv cannot open is
# skipped, and the charset name is read as glibc reads it (quotes, a ';' or
# a CRLF header's '\r' dropped), since musl's iconv_open is stricter.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x $BX ]] || { echo "gettext-charset: missing binary $BX"; exit 1; }
kind=$("$BX" -c 'PATH=; type -t bashgettext' 2>/dev/null || true)
[[ $kind == builtin ]] || { echo "gettext-charset: SKIP (bashgettext is not a builtin)"; exit 0; }

# The message locale: en_US.UTF-8, or another installed UTF-8 one. Without any there
# is nothing to translate, as in GNU gettext.
EN=
for l in en_US.UTF-8 $(locale -a 2>/dev/null | grep -iE '^[^CP].*utf-?8'); do
  [[ -n $(LC_ALL=$l "$BX" --norc -c : 2>&1) ]] || { EN=$l; break; }
done
[[ -n $EN ]] || { echo "gettext-charset: SKIP (no UTF-8 locale but C.UTF-8 installed)"; exit 0; }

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
for d in fr ru utf none ph unk asc de long empty q semi crlf sfx kt; do mkdir -p "$L/$d/LC_MESSAGES"; done
mo_write "$L/fr/LC_MESSAGES/t.mo" '' "$(ct ISO-8859-1)" 'Hello' $'Bonjour \xe9' \
  '%d file\0%d files' $'%d fichier \xe0\\0%d fichiers \xe0'
mo_write "$L/ru/LC_MESSAGES/t.mo" '' "$(ct KOI8-R)" 'Hello' $'\xf0\xd2\xc9\xd7\xc5\xd4'
mo_write "$L/utf/LC_MESSAGES/t.mo" '' "$(ct UTF-8)" 'Hello' 'Grüße'
mo_write "$L/none/LC_MESSAGES/t.mo" '' 'Project-Id-Version: x' 'Hello' $'raw \xe9'
mo_write "$L/ph/LC_MESSAGES/t.mo" '' "$(ct CHARSET)" 'Hello' $'raw \xe9'
mo_write "$L/unk/LC_MESSAGES/t.mo" '' "$(ct X-NO-SUCH-CHARSET)" 'Hello' $'raw \xe9'
mo_write "$L/asc/LC_MESSAGES/t.mo" '' "$(ct ASCII)" 'Hello' $'bad \xe9'
mo_write "$L/de/LC_MESSAGES/t.mo" '' "$(ct UTF-8)" 'Hello' 'Hallo'
mo_write "$L/long/LC_MESSAGES/t.mo" '' "$(ct "ISO-8859-1$(printf 'X%.0s' {1..60})")" 'Hello' $'raw \xe9'
mo_write "$L/empty/LC_MESSAGES/t.mo" '' "$(ct '""')" 'Hello' $'raw \xe9'
mo_write "$L/q/LC_MESSAGES/t.mo" '' "$(ct '"ISO-8859-1"')" 'Hello' $'quoted \xe9'
mo_write "$L/semi/LC_MESSAGES/t.mo" '' "$(ct 'ISO-8859-1;')" 'Hello' $'semi \xe9'
mo_write "$L/crlf/LC_MESSAGES/t.mo" '' "$(ct $'ISO-8859-1\r')" 'Hello' $'crlf \xe9'
mo_write "$L/sfx/LC_MESSAGES/t.mo" '' "$(ct 'ISO-8859-1//TRANSLIT')" 'Hello' $'sfx \xe9'
mo_write "$L/kt/LC_MESSAGES/t.mo" '' "$(ct KOI8-T)" 'Hello' 'plain ascii'

run() {
  env -i PATH=/nonexistent TEXTDOMAINDIR="$L" TEXTDOMAIN=t LANG="$EN" "$@" 2>&1 | od -An -c | tr -s ' \n' ' '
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
is 'no charset or an empty one: the bytes as they are' \
  "$(run LANGUAGE=none "$BX" -c 'bashgettext t Hello'; run LANGUAGE=empty "$BX" -c 'bashgettext t Hello')" \
  "$(cs $'raw \xe9')$(cs $'raw \xe9')"
is 'the CHARSET placeholder, an unknown or an over-long charset skips the catalog, as glibc does' \
  "$(run LANGUAGE=ph:de "$BX" -c 'bashgettext t Hello'; run LANGUAGE=unk:de "$BX" -c 'bashgettext t Hello'; run LANGUAGE=long:de "$BX" -c 'bashgettext t Hello')" \
  "$(cs Hallo)$(cs Hallo)$(cs Hallo)"
is 'an unknown charset and no other catalog: status 1, and $"..." gives the msgid' \
  "$(run LANGUAGE=unk "$BX" -c 'bashgettext t Hello; printf "%s|" $?; printf %s $"Hello"')" "$(cs '1|Hello')"
is 'a quoted charset, a trailing ;, a CRLF header and a //suffix are read as glibc reads them' \
  "$(run LANGUAGE=q "$BX" -c 'bashgettext t Hello'; run LANGUAGE=semi "$BX" -c 'bashgettext t Hello'; run LANGUAGE=crlf "$BX" -c 'printf %s $"Hello"'; run LANGUAGE=sfx "$BX" -c 'bashgettext t Hello')" \
  "$(cs 'quoted é')$(cs 'semi é')$(cs 'crlf é')$(cs 'sfx é')"
is 'a plain ASCII translation in a charset musl lacks (KOI8-T) is used' \
  "$(run LANGUAGE=kt "$BX" -c 'bashgettext t Hello')" "$(cs 'plain ascii')"
is 'a translation that does not convert skips the catalog, as GNU does' \
  "$(run LANGUAGE=asc:de "$BX" -c 'bashgettext t Hello')" "$(cs 'Hallo')"

is 'empty message ID retrieves the header' \
  "$(run LANGUAGE=fr "$BX" -c 'bashgettext t ""')" "$(cs "$(ct ISO-8859-1)")"
is 'OUTPUT_CHARSET applies to singular and plural catalog results' \
  "$(run LANGUAGE=fr OUTPUT_CHARSET=ISO-8859-1 "$BX" -c 'bashgettext t Hello; printf "|"; bashgettext t "%d file" "%d files" 2')" \
  "$(cs $'Bonjour \xe9|%d fichiers \xe0')"
is 'explicit ASCII uses the character locale for transliteration' \
  "$(run LANGUAGE=utf OUTPUT_CHARSET=US-ASCII "$BX" -c 'bashgettext t Hello')" "$(cs 'Grusse')"
is 'C character locale uses its ASCII substitutions and transliterations' \
  "$(run LANGUAGE=fr LC_CTYPE=C "$BX" -c 'bashgettext t Hello'; run LANGUAGE=ru LC_CTYPE=C "$BX" -c 'bashgettext t Hello')" \
  "$(cs 'Bonjour ?')$(cs Privet)"

echo "gettext-charset: $pass passed, $fail failed"
((fail == 0))
