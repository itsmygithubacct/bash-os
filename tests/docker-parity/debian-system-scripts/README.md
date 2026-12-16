# Debian system scripts

Shell scripts copied from the local `bash-os:parity-debian` image. The set is every executable shell script shipped by a package that is Essential, or whose priority is required, important, or standard.

`collect.sh` refreshes `tree/files/` and `origin.tsv` from that image. The scripts keep their upstream copyright headers. `tree/data/` holds small fixtures created here, not taken from Debian.

`run-parity.sh` runs the cases in `cases/` through `scripts/docker-parity.py` on `bash-os:parity-debian` and `bash-os:parity-bash-os-tools`, the bash-os image with the external programs these scripts call. Each collected script is interpreted by the image shell already running the case. The cases stay offline: they do not change accounts, clocks, disks, or the network. Init scripts, cron jobs, and account or certificate helpers are in the collection and are syntax-checked, and they are not executed.

Build the candidate layers first, with both base images present. `PARITY_CANDIDATE` selects another candidate image.

```sh
tests/parity-bash-os/debian-tools/rebuild-image.sh
tests/docker-parity/debian-system-scripts/collect.sh
tests/docker-parity/debian-system-scripts/run-parity.sh
```
