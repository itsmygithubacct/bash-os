# Updating Bash OS

`bash-os-update` selects a standalone shell for the current user. Both
container images include it. On another Linux machine, use
`scripts/bash-os-update` from this repository or install a copy in a
directory on your path.

## Use a delivered build

Run these commands on a target that has received builds from your builder.

```sh
bash-os-update                  # latest stable release delivered
bash-os-update --dev            # newest development build delivered
bash-os-update --local          # exact local rebuild delivered
bash-os-update --status         # selected, previous and available builds
bash-os-update --rollback       # swap selected and previous
~/.local/bin/bash-os            # start the selected shell
```

A switch affects new invocations through `~/.local/bin/bash-os`. It leaves
open sessions, `/bin/bash`, the boot image, the OS release file and any
interpreter runtimes in place. Keep the original shell for recovery. Store
the home directory on persistent storage to keep the builds across reboots.
Rolling back requires a previous selection. Repeating the same selection
preserves the previous one.

## Choose a source once

For an up-to-date pair, have the builder resolve the version before sending
anything. The [three-way explorer](../scripts/parity/twin3/README.md) calls
the configured adapter for that step.

| Explorer input | Source for both Bash OS targets |
| --- | --- |
| `:update` | Commit behind the newest published stable release |
| `:update --dev` | Tip of the highest numeric `work/X.Y.Z` branch |
| `:rebuild` | One snapshot of the local parity inputs, including edits |
| `:update --twin` | Source tree recorded by an earlier twin build, when supported |

Resolve tags to commits. Compare versions numerically and check the selected
ref against `VERSION`. Freeze one Git tree before starting either build.
Use the same snapshot for the parity image and the board, even if the branch
moves. Two development builds can have the same release number and different
code. Compare the full tree IDs. Executable digests differ across architectures.

A current standalone build carries the [source notices](build-profiles.md#inspecting-and-reproducing-a-selection)
in its `.bashos.notices` ELF section. Copy the complete executable when
delivering it. Keep all accompanying licences in the release archive.

Run builds and smoke checks in disposable VMs. Build a static binary for the
target CPU and ABI. Include the same optional commands where the platform
supports them. A standalone shell does not install the parity image's Perl,
Python or other runtime data. Keep build credentials and device configuration
outside the source tree and build guests.

## Deliver a build

The receiver works offline. It selects from the last builds delivered on
each channel. It does not contact a repository or compile code on the device.
A new device needs a delivery before the first switch. The builder chooses
the transport and authenticates both the device and the build record.

Pass metadata as separate arguments and the executable on standard input.
For example, on a device with a previously transferred file, set `version`,
`commit`, `tree`, `machine` and `sha256` from a trusted build record, then run

```sh
bash-os-update --stage dev "$version" "$commit" "$tree" "$machine" "$sha256" < bash-static
bash-os-update --dev --expect "$tree"
```

Use `stable`, `dev` or `local` as the first argument after `--stage`.
The version is numeric `X.Y.Z`. The commit and tree are 40 lowercase hex
digits each. The machine must match the target's `uname -m`. The SHA-256
digest is 64 lowercase hex digits. Authenticate that digest separately from
the received bytes. A checksum alone cannot establish who built a file.

The receiver checks the size (at most 128 MiB), digest and ELF machine before
saving the file. An ELF machine check cannot distinguish all CPU features,
floating-point ABIs or library dependencies. Test compatibility before
activation. Stage both targets before switching either. Pass `--expect TREE`
to prevent a channel change from selecting a different source during the
switch. Reconnect the affected panes only after both selections succeed.

The receiver keeps versioned files in `~/.local/share/bash-os/builds` and
changes the selected symlink by rename. It refuses to replace an unrelated
`~/.local/bin/bash-os`. A failed verification leaves the running shell and
selection unchanged. Keep enough free space for the new file and at least
one previous build. This command uses a full Bash OS shell or Bash with the
standard Linux file utilities, including `flock`, `od` and `sha256sum`.
