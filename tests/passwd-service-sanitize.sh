#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# passwd-service.py, or with the word su su-service.py, on a build of that
# command for AddressSanitizer and UBSan.
# Usage: passwd-service-sanitize.sh [BASH [su]]
set -euo pipefail
name=${2:-passwd}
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
build "$BT"/examples/loadables/"$name".c "$BT"/builtins/_bashauth_{passwd_lookup,pwverify,cred_exec}.c \
  "$BT"/builtins/_bashos_authcrypto_argon2id.c "$BT"/builtins/_monocypher_*.c -o "$d/$name.so"
# The test runs its shells under other uids, which must be able to read this.
cp "${1:-out/bash}" "$d/real"
# Only the shell under test loads it, not a program that su starts from there.
printf 'enable -f %q %s\nunset LD_PRELOAD BASH_ENV\n[[ -z $given ]] || export BASH_ENV=$given\nunset given\n' \
  "$d/$name.so" "$name" > "$d/load.sh"
printf '#!/bin/bash\nexport given=${BASH_ENV-}\nexport LD_PRELOAD=%q BASH_ENV=%q\nexport ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1\nexec %q "$@"\n' \
  "$("$CC" -print-file-name=libasan.so)" "$d/load.sh" "$d/real" > "$d/bash-os"
chmod 755 "$d"/*
python3 "tests/$name-service.py" "$d/bash-os"
