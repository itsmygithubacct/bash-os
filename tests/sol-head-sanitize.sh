#!/usr/bin/env bash
# Compile only under the campaign build gate. Test the production head source
# as a module in the real shell, with the complete head option/state suite.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
: "${BASHOS_TASK_DIR:?evidence directory required}"
CC=${CC:-cc}
. config/versions.sh
BT="$HERE/build/bash-$BASH_SRC_VERSION"
d="$BASHOS_TASK_DIR/sanitize"
mkdir -p "$d"
"$CC" -O1 -g -fPIC -shared -Wl,-Bsymbolic -fsanitize=address,undefined \
  -DHAVE_CONFIG_H -Iloadables/common -I"$BT" -I"$BT/include" -I"$BT/builtins" \
  loadables/head.c -o "$d/head.so"
printf '#!/bin/bash\nexport LD_PRELOAD=%q\nexport SOL_HEAD_MODULE=%q\nexec %q "$@"\n' \
  "$("$CC" -print-file-name=libasan.so)" "$d/head.so" "$(realpath "${1:-out/bash-sol-head}")" > "$d/bash-os"
chmod +x "$d/bash-os"
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  python3 tests/sol-head-options.py "$d/bash-os"

ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 REVIEW_MODULE="$d/head.so" python3 tests/review-head-descriptors.py "$d/bash-os"
