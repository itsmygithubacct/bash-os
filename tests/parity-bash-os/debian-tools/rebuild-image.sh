#!/bin/sh
# Build the candidate layers that the Debian script cases need, each under its
# own tag. bash-os:parity-bash-os itself stays as Dockerfile.parity-bash-os
# built it, so a rebuild never stacks one tools layer on another.
set -eu
cd "$(dirname "$0")/../../.."
docker build --pull=false -f Dockerfile.parity-bash-os-tools \
    -t bash-os:parity-bash-os-tools tests/parity-bash-os/debian-tools
docker build --pull=false -f Dockerfile.parity-bash-os-perl \
    -t bash-os:parity-bash-os-perl tests/parity-bash-os/debian-tools
