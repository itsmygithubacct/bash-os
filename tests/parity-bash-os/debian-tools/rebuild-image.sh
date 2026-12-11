#!/bin/sh
# Rebuild the parity candidate tag with command paths and the tools the
# Debian scripts exec. Keeps the previous image under a dated tag.
set -eu
cd "$(dirname "$0")/../../.."
if ! docker image inspect bash-os:parity-bash-os-20261103 >/dev/null 2>&1; then
    docker tag bash-os:parity-bash-os bash-os:parity-bash-os-20261103
fi
tests/parity-bash-os/debian-tools/build-binaries.sh \
    tests/parity-bash-os/debian-tools/bin
docker build --pull=false \
    -f Dockerfile.parity-bash-os-tools \
    -t bash-os:parity-bash-os \
    tests/parity-bash-os/debian-tools
