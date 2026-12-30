#!/usr/bin/env bash
# The checks that nano and the games have of themselves. A normal build leaves
# them out, so they are compiled here and loaded into the shell.
# Usage: tests/selftests.sh [BASH-OS-BINARY]
# A whole shell with them: CPPFLAGS=-DBASHOS_SELFTESTS=1 ./build.sh ..., and
# BASH_OS_SELFTESTS=1 for the tests of it, as the cross builds in CI do.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd); cd "$HERE"
CC=${CC:-cc}
BT="build/bash-$(. config/versions.sh; echo "$BASH_SRC_VERSION")"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
names=(nano ts hl bsdgames)
mkdir -p "$d/helpers/builtins" "$d/objects"
python3 config/stage-helpers.py --stage "$HERE" "$d/helpers" "${names[@]}"
jobs=()
for source in "$d/helpers/builtins/"*.c "${names[@]/%/.c}"; do
  [[ $source == /* ]] || source=loadables/$source
  "$CC" -O2 -fPIC -DHAVE_CONFIG_H -DBASHOS_SELFTESTS=1 -I"$BT" -I"$BT/include" -I"$BT/builtins" \
    -I"$d/helpers/builtins" -Iloadables/common -c "$source" -o "$d/objects/$(basename "${source%.c}").o" & jobs+=($!)
done
for job in "${jobs[@]}"; do wait "$job"; done
"$CC" -shared -Wl,-Bsymbolic "$d/objects/"*.o -lm -ldl -lpthread -o "$d/tests.so"
target=$(realpath "${1:-out/bash}")
printf '[[ $BASH == %q ]] || return 0\n' "$target" > "$d/load.sh"
for name in "${names[@]}"; do printf 'enable -f %q %q || exit 99\n' "$d/tests.so" "$name" >> "$d/load.sh"; done
export BASH_OS_SELFTESTS=1 TS_REQUIRE_NANO_STATUSBAR=1
FINAL_LOAD_ENV="$d/load.sh" FINAL_ASAN_LIB='' python3 tests/final-smoke.py "$target" terminal
LARGE_LOAD_ENV="$d/load.sh" LARGE_ASAN_LIB='' python3 tests/large-smoke.py "$target" bsdgames
TS_LOAD_ENV="$d/load.sh" TS_ASAN_LIB='' TS_LSAN_SUPP=/dev/null python3 tests/opus-ts-highlight.py "$target"
