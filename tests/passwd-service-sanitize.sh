#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# passwd-service.py with passwd built for AddressSanitizer and UBSan.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd); cd "$HERE"
CC=${CC:-cc}
BT="build/bash-$(. config/versions.sh; echo "$BASH_SRC_VERSION")"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
chmod 755 "$d"
# Variable tracking takes minutes on the unrolled loops of monocypher.c.
build() {
  "$CC" -O1 -g -fno-var-tracking -fPIC -shared -Wl,-Bsymbolic -fsanitize=address,undefined \
    -DHAVE_CONFIG_H -Iloadables/common -I"$BT" -I"$BT/include" -I"$BT/builtins" \
    -I"$BT/examples/loadables" "$@"
}
build "$BT"/examples/loadables/passwd.c "$BT"/builtins/_bashauth_{passwd_lookup,pwverify}.c \
  "$BT"/builtins/_bashos_authcrypto_argon2id.c "$BT"/builtins/_monocypher_*.c -o "$d/passwd.so"
# The test runs its shells under other uids, which must be able to read this.
cp "${1:-out/bash}" "$d/real"
printf 'enable -f %q passwd\n' "$d/passwd.so" > "$d/load.sh"
printf '#!/bin/bash\nexport LD_PRELOAD=%q BASH_ENV=%q\nexport ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1\nexec %q "$@"\n' \
  "$("$CC" -print-file-name=libasan.so)" "$d/load.sh" "$d/real" > "$d/bash-os"
chmod 755 "$d"/*
python3 tests/passwd-service.py "$d/bash-os"
