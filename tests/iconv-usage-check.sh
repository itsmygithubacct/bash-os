#!/usr/bin/env bash
# r86-a3-007: iconv --usage and iconv -? against glibc iconv.
# usage: tests/iconv-usage-check.sh BASH
# BASH is a bash-os binary with the iconv builtin. Host iconv is the oracle
# for the short synopsis; -? must match this binary's own --help.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
[[ -x "$BX" ]] || { echo "iconv-usage-check: SKIP (no bash binary)"; exit 0; }
command -v iconv >/dev/null || { echo "iconv-usage-check: SKIP (no host iconv)"; exit 0; }

d=$(mktemp -d "${TMPDIR:-/tmp}/iconv-usage-check.XXXXXX")
trap 'rm -rf "$d"' EXIT
pass=0
fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
no() { echo "  FAIL  $*"; fail=$((fail + 1)); }
B() { "$BX" --noprofile --norc -c 'PATH=; iconv "$@"' _ "$@"; }

if ! B -l >/dev/null 2>"$d/probe.err"; then
    echo "iconv-usage-check: SKIP ($(head -1 "$d/probe.err"))"
    exit 0
fi

printf '%s\n' \
    'Usage: iconv [-lcs?V] [-f NAME] [-t NAME] [-o FILE] [--from-code=NAME]' \
    '            [--to-code=NAME] [--list] [--output=FILE] [--silent] [--verbose]' \
    '            [--help] [--usage] [--version] [FILE...]' >"$d/expect"
iconv --usage >"$d/host.usage" 2>"$d/host.usage.err"
cmp -s "$d/expect" "$d/host.usage" && [[ ! -s "$d/host.usage.err" ]] \
    && ok "pinned synopsis matches host iconv --usage" \
    || no "pinned synopsis differs from host iconv --usage"

B --usage >"$d/usage.out" 2>"$d/usage.err"
urc=$?
[[ $urc == 0 ]] && ok "--usage exits 0" || no "--usage rc=$urc"
cmp -s "$d/usage.out" "$d/expect" && ok "--usage bytes match glibc" || no "--usage bytes differ"
[[ ! -s "$d/usage.err" ]] && ok "--usage stderr empty" || no "--usage stderr: $(<"$d/usage.err")"

B --help >"$d/help.out" 2>"$d/help.err"
hrc=$?
B '-?' >"$d/q.out" 2>"$d/q.err"
qrc=$?
[[ $hrc == 0 && $qrc == 0 ]] && ok "--help and -? exit 0" || no "--help rc=$hrc -? rc=$qrc"
cmp -s "$d/help.out" "$d/q.out" && ok "-? matches --help" || no "-? differs from --help"
[[ ! -s "$d/q.err" && ! -s "$d/help.err" ]] && ok "-? and --help stderr empty" || no "help stderr not empty"
grep -qi 'usage' "$d/q.out" && ok "-? contains usage" || no "-? missing usage"

B --usage --bogus >"$d/ub.out" 2>"$d/ub.err"
ubrc=$?
[[ $ubrc == 0 ]] && cmp -s "$d/ub.out" "$d/expect" && [[ ! -s "$d/ub.err" ]] \
    && ok "--usage wins over a following unknown option" \
    || no "--usage --bogus rc=$ubrc"

B '-c?' >"$d/cq.out" 2>"$d/cq.err"
cqrc=$?
[[ $cqrc == 0 ]] && cmp -s "$d/cq.out" "$d/help.out" \
    && ok "-c? is help" || no "-c? rc=$cqrc"

B --bogus >"$d/bogus.out" 2>"$d/bogus.err"
brc=$?
[[ $brc != 0 ]] && grep -q -- '--usage' "$d/bogus.err" \
    && ok "--bogus still fails and names --usage" \
    || no "--bogus rc=$brc err=$(<"$d/bogus.err")"

mkdir -p "$d/bin"
cat >"$d/bin/iconv" <<EOF
#!/bin/bash
exec $(printf '%q' "$BX") --noprofile --norc -c 'PATH=; iconv "\$@"' _ "\$@"
EOF
chmod +x "$d/bin/iconv"
PATH="$d/bin:/usr/bin:/bin" bash -s >"$d/repro.out" 2>&1 <<'REPRO'
fail=0
echo "## control: iconv --help"; iconv --help >/dev/null 2>&1; echo "s=$?"
echo "## iconv -f NOSUCH (error message)"; iconv -f NOSUCH -t UTF-8 </dev/null 2>&1 | head -2
echo "## iconv --bogus (error message)"; iconv --bogus </dev/null 2>&1 | head -2
for a in --usage "-?"; do o=$(iconv "$a" 2>&1); s=$?; echo "## iconv $a -> s=$s"; echo "$o" | head -2
  [[ $s == 0 ]] && grep -qi 'usage' <<<"$o" || { echo "FAIL: iconv $a"; fail=1; }; done
(( fail )) && echo FAIL || echo PASS; exit $fail
REPRO
rrc=$?
[[ $rrc == 0 ]] && grep -q '^PASS$' "$d/repro.out" && ok "repro PASS" || no "repro rc=$rrc"
echo "---- repro ----"
cat "$d/repro.out"

echo
echo "iconv-usage-check: $pass passed, $fail failed"
[[ $fail == 0 ]]
