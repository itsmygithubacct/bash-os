#!/usr/bin/env bash
# tests/crypto-crypt-check.sh [BINARY] — crypto crypt gives crypt(3) hashes
# of the requested method (chpasswd -c, r90-a1-001) and rejects settings the
# C library would silently hash as DES.
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
BX=$(readlink -f "${1:-$HERE/out/bash}")
pass=0; fail=0
ok(){ echo "  PASS  $*"; pass=$((pass+1)); }
no(){ echo "  FAIL  $*"; fail=$((fail+1)); }
cr(){ "$BX" -c 'PATH=; crypto crypt "$@"' _ "$@" 2>/dev/null; }

# Known answers (the same values from openssl passwd and libxcrypt crypt).
want6='$6$abcdefgh$ltjgWl6579NluT/Vi1nwEvcil.G5Nbc4NiXZaNGStk8PSwGfQv72N2CKPPrVACtLtip/cZ/1GM/O6IND4WQhG.'
want5='$5$rounds=6000$salt$j1Mf5Yl6t2W4bhngdqZfV/f142k/CvWD9VpnDIHcdz1'
want1='$1$salt$ez2vlPGdaLYkJam5pWs/Y1'
want2='$2b$05$abcdefghijklmnopqrstuuOQiyCxlgf/oeuTqixKmWdcYUh4Hjl0a'
wantd='abNANd1rDfiNc'
for pair in "\$6\$abcdefgh\$|$want6" "\$5\$rounds=6000\$salt\$|$want5" "\$1\$salt\$|$want1" \
            "\$2b\$05\$abcdefghijklmnopqrstuu|$want2" "ab|$wantd"; do
  s=${pair%%|*} w=${pair#*|}
  got=$(cr -p secret -s "$s"); rc=$?
  [[ $rc == 0 && $got == "$w" ]] && ok "crypt $s" || no "crypt $s rc=$rc got=$got"
done

got=$("$BX" -c 'PATH=; crypto crypt -p secret -s "$1" -o v && printf %s "$v"' _ '$1$salt$' 2>/dev/null)
[[ $got == "$want1" ]] && ok "crypt -o VAR" || no "crypt -o VAR got=$got"

for s in '$y$j9T$abc' '$9$salt' '$$x' 'a:' '$'; do
  got=$(cr -p secret -s "$s"); rc=$?
  [[ $rc == 1 && -z $got ]] && ok "crypt rejects $s" || no "crypt $s rc=$rc got=$got"
done

cr -p secret >/dev/null; rc=$?
[[ $rc == 2 ]] && ok "crypt without -s is a usage error" || no "crypt without -s rc=$rc"
cr -p secret -s ab -o 1x >/dev/null; rc=$?
[[ $rc == 2 ]] && ok "crypt -o rejects a bad name" || no "crypt -o 1x rc=$rc"

echo "crypto-crypt-check: $pass passed, $fail failed"
exit $(( fail>0 ? 1 : 0 ))
