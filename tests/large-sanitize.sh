#!/usr/bin/env bash
# Exercise complex import parsers with instrumented runtime loadables.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd); cd "$HERE"
CC=${CC:-cc}
BT="build/bash-$(. config/versions.sh; echo "$BASH_SRC_VERSION")"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
names=(awk jq bc vec coreutils fdisk dhcpd curl bsdgames)
printf 'set -e\n' > "$d/load.sh"
# curl hashes with a helper library; a build with a small profile may have
# been the last in the build folder, so the sources come from here.
mkdir -p "$d/helpers/builtins" "$d/helpers/examples/loadables"
python3 config/stage-helpers.py --stage "$HERE" "$d/helpers" curl > /dev/null
deps_prefix=$(CC="$CC" ./build-deps.sh --for-builtins jq blkid)
for name in "${names[@]}"; do
  libraries=()
  if [[ $name == jq ]]; then
    libraries=("$deps_prefix/lib/libjq.a" "$deps_prefix/lib/libonig.a")
  elif [[ $name == curl ]]; then
    libraries=("$d/helpers/builtins/_mbedtls_sha256.c")
  fi
  "$CC" -O1 -g -fPIC -shared -Wl,-Bsymbolic -fsanitize=address,undefined \
    -DHAVE_CONFIG_H -I"$BT" -I"$BT/include" -I"$BT/lib" -Iloadables/common \
    -I"$BT/builtins" -I"$BT/examples/loadables" -I"$d/helpers/builtins" -I"$deps_prefix/include" "loadables/$name.c" "${libraries[@]}" -lm -o "$d/$name.so"
  printf 'enable -f %q %q\n' "$d/$name.so" "$name" >> "$d/load.sh"
done
LARGE_LOAD_ENV="$d/load.sh" LARGE_ASAN_LIB=$("$CC" -print-file-name=libasan.so) \
  python3 tests/large-smoke.py "${1:-out/bash}" "${names[@]}"
