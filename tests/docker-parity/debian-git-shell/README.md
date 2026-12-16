# Debian git shell tools

Shell programs copied from the local `bash-os:parity-debian` image. Git's package priority is optional, so these were outside the Essential and standard script collection. `git-instaweb` and `git-web--browse` are left out. The sample hooks are the shell ones. The git binary and `git-sh-i18n--envsubst` are not copied.

`tree/git-exec/git` is a wrapper written here. It answers `--exec-path` and `sh-i18n--envsubst`. On Debian every other command is `/usr/bin/git`. On the candidate the same wrapper answers the plumbing these scripts call that the builtin does not implement, then uses the builtin so object ids stay on that git. `git-request-pull` calls `/usr/bin/perl` by absolute path, so the candidate image layer `Dockerfile.parity-bash-os-perl` adds that binary. Its base tag is `bash-os:parity-bash-os-tools`. The November 3 image tag stays on the original image. The cases build repositories under `/tmp` and do not use the network.

Build the candidate layers first, with both base images present. `PARITY_CANDIDATE` selects another candidate image.

```sh
tests/parity-bash-os/debian-tools/rebuild-image.sh
tests/docker-parity/debian-git-shell/collect.sh
tests/docker-parity/debian-git-shell/run-parity.sh
```
