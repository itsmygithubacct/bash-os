# bash-os

GNU Bash 5.3.20 with Linux utilities **compiled into the shell as builtins**.
Commands such as `ls`, `grep`, `sed`, `ps`, `httpd`, `pax`, `flock` and `expr`
work with an empty `PATH`. One binary supplies the shell and the userland.

```
$ out/bash -c 'type -t ls; PATH=; printf "a\nb\n" | grep b'
builtin
b
```

## Why

Three uses drive it:

1. **A standalone bash binary** — one file that is a working shell *and* the
   commands a script needs, with nothing else installed. `./build.sh --static`
   produces it.
2. **Teaching bash as a real language** — the loadables are small, readable C
   that show how bash's builtin interface actually works.
   `docs/anatomy-of-a-loadable.md` walks through one, `docs/tutorial/greet.c`,
   and the three ways to run it; `tests/tutorial.sh` keeps the page honest.
3. **A userland for small Linux devices** — bash as PID 1 with these builtins
   replaces busybox on space- and fork-constrained boards. The
   `lichee-nano-bashos` appliance (a separate project) is the first such consumer.

## Build

The `full` profile in the 0.1.13 source tree adds **799 builtins** to Bash.
The [profile guide](docs/build-profiles.md#commands-added-in-0112) lists the
100 names added since 0.1.11, including `dpkg`, `logrotate`, `modprobe`, `unzip`
and `zip`. See the [changelog](CHANGELOG.md) for the change to
`less` when reading a named pipe or device.

Find prebuilt Linux x86-64 binaries in the
[latest published release](https://github.com/itsmygithubacct/bash-os/releases/latest).
Check the version before downloading, as the source tree can be ahead of
the release. The static archive contains a standalone executable.
The release manifest lists the dynamic build's library requirements.
Verify downloads against the release's `SHA256SUMS`.

```sh
./build.sh                                       # full collection -> out/bash
./build.sh --profile core                        # everyday tools -> out/bash-core
./build.sh --level 3 --static                    # device tools -> out/bash-device-static
./build.sh --profile desktop                     # editors and terminal graphics
./build.sh --include cut,seq --name small        # exactly two injected builtins
./build.sh --profile core --include nano,ts      # profile plus selected commands
./build.sh --list-profiles                       # levels, sizes of command sets, purposes
./build.sh --list-loadables                      # all names, including optional loadables
./build.sh --profile core --print-list > selected.list
./build.sh --list selected.list                  # build from the saved list
```

Levels 0–5 select `shell`, `pure`, `core`, `device`, `server` and `full`.
Select `desktop` by name. Use `--include` or `--include-list` with a profile
to extend it. Either option on its own starts with an empty selection.
`--exclude` applies last. The build checks required companion builtins before
compilation and selects shared C helpers and libraries automatically.

Two optional loadables embed [Perl](docs/perl.md) and [CPython](docs/python.md). A
third, `nmcli`, controls [NetworkManager](docs/networkmanager.md).
The [profile guide](docs/build-profiles.md#optional-interpreters) shows how
to build both. The `full` profile already includes the `uv` builtin, which
runs the [separately installed uv executable](docs/packages.md#uv).

Outputs are stripped (`--no-strip` keeps symbols). Each binary comes with a
resolved `.loadables.list`, a `.manifest.json` with its selection and checksums,
a readable `.manifest.txt` and a `.manifest.notices.txt` with GNU Bash’s
licence and the project, command and private dependency notices.
The Bash 5.3 source and official patches 001–020 are pinned by SHA-256 in
`config/versions.sh`.

All builds need Python 3 and the usual C build tools. The `shell` and `pure`
profiles need no additional development libraries. The `core` and `device`
profiles need PCRE2 for `grep` and zlib, bzip2, liblzma and libzstd for
the archive code shared by `pax` and `tar`. On glibc systems, the `server`
and `full` profiles also need libcrypt for `crypto`.

Builds that select `jq`, `blkid`, or `file` automatically prepare the pinned
libjq, Oniguruma, libblkid, or libmagic archives they need. The first such
build downloads sources and needs Python 3.12+ and make. Selecting `file` also
builds zlib, bzip2 and liblzma for compressed input and requires CMake. To prepare
the pinned libraries for a host or cross compiler in a private prefix, run

```sh
CC=riscv64-unknown-linux-musl-gcc ./build-deps.sh
CC=riscv64-unknown-linux-musl-gcc ./build.sh --static \
  --deps-prefix out/deps/riscv64-unknown-linux-musl
```

Dynamic builds can also load commands at runtime from packages.
`build-packages.sh` builds one `pkg` package per loadable and checks that the
smallest dynamic build loads it; `sign-packages.sh` signs packages into a
release. See [loadable packages](docs/packages.md).

See [build profiles](docs/build-profiles.md) for the profile table, list format,
output naming, dependencies, cross testing and your own `EXTRA_LOADABLES`.
The [loadable status table](docs/loadables-status.md) and
[CSV](docs/loadables-status.csv) list the full catalog, profiles, test evidence,
historical BusyBox/Linux comparison data and recommended next work. The table
also lists [optional integrations](docs/loadables-status.md#optional-integrations)
and dates the inventory review separately from the recorded measurements.
The [head/sed](docs/head-sed.md), [fold](docs/fold.md),
[expand](docs/expand.md), [bc](docs/bc.md), [nl](docs/nl.md),
[pr](docs/pr.md) and [tac](docs/tac.md) reports describe the corrected behavior,
measured workloads and remaining option limits.

`clear` (also named `bashclear`) clears the terminal from `core` upward,
including static builds without terminfo files. Use `clear -x` to preserve
scrollback or `clear -T xterm` to override `TERM`.
`base32`, `base64`, `basenc`, `b2sum`, `sha1sum`, `sha224sum`, `sha256sum`, `sha384sum`, `sha512sum`, `md5sum`, `gzip`, `gunzip`, `uncompress`, `bzip2`, `bunzip2`, `bzcat`, `xz`, `unxz`, `xzcat`, and `tar` are also builtins from `core` upward.
The GNU interfaces and supported options are documented in
[GNU command compatibility](docs/gnu-compatibility.md).

[Clearing the terminal](docs/clear.md) lists supported types, options and
the compatibility limits of the built-in table.

`gpu`, included in `desktop` and `full`, adds a persistent pixel canvas, terminal
input, image export and optional GLES2 shader rendering. Run
`out/bash-desktop examples/gpu-dashboard.sh` for a live system graph, or
`out/bash-desktop examples/gpu-shader.sh` for an animated shader.
[Graphics from Bash](docs/gpu.md) covers drawing, transport fallback and the
Kilix DMA-BUF path. The canvas works without graphics drivers; shader rendering
loads GBM/EGL/GLES libraries on demand.

`ptybroker` provides independent local PTYs with bounded binary I/O and
attach/detach. `screen` uses it for live panes, targeted input and resizing.
[Persistent local PTYs](docs/ptybroker.md) documents the commands and their
raw-history contract. Both commands are included in `desktop` and `full`.

## Updating a standalone shell

Use [bash-os-update](docs/updates.md) to select a verified build delivered
by a trusted builder. Run it with no options for stable, with `--dev` for
the latest development build, or with `--local` for an exact rebuild.
Start `~/.local/bin/bash-os` to use the selected version. The system shell
and any open terminals stay in place.

## Docker

Build a Debian reference userland for parity testing with the full catalog,
Perl, Python and the pinned uv executable.

```sh
docker build -f Dockerfile.parity -t bash-os:parity-debian .
docker run --rm bash-os:parity-debian -c 'ls --version; jq --version; uv --version'
docker run --rm bash-os:parity-debian -c 'parity-reference-inventory --check-image' > reference-inventory.json
```

The [Debian parity image](docs/parity-debian.md) includes GNU tools, networking
and service counterparts, security tools, editors, terminal/graphics libraries,
and independent language APIs. Every catalog entry has an explicit reference
mapping. Custom project interfaces retain their contract requirements. The
image records installed versions and does not establish behavioral parity.

Build the corresponding bash-os image from source, including every standard
and optional loadable:

```sh
docker build -f Dockerfile.parity-bash-os -t bash-os:parity-bash-os .
docker run --rm bash-os:parity-bash-os /usr/share/bash-os/inventory.sh
docker image inspect bash-os:parity-debian bash-os:parity-bash-os --format '{{index .RepoTags 0}} {{.Size}}'
```

This image starts from `scratch`, with the full static binary, embedded Perl
and Python runtime data, uv, and the shared libraries and data needed by optional
rendering and system interfaces. Its default user is numeric ID 2000. The
[paired-image workflow](docs/parity-debian.md#paired-bash-os-image) describes
the command path, runtime inventory and fixture requirements.

To compare the two images, use the [Docker parity runner](docs/docker-parity.md).
For interactive comparisons over SSH, see the [twin setup guide](scripts/parity/test-parity.md).
It mirrors scripts or live terminal input into independent containers, records
replayable inputs, and compares output, exit status, and filesystem changes:

```sh
python3 scripts/parity/docker-parity.py suite --workspace /path/on/nvme/bash-os-parity --timeout 120
python3 scripts/parity/docker-parity.py live --workspace /path/on/nvme/bash-os-parity
```

The defaults are `bash-os:parity-debian` and `bash-os:parity-bash-os`; override
them with `--reference` and `--candidate`. The reference must run Bash 5.3.20.
The [parity suite](docs/docker-parity.md#parity-suite) runs the cases in
`tests/docker-parity/suite` through the runner with
`scripts/parity/docker-parity-suite.py` and checks them against its known differences.

Build a minimal local image from the static binary:

```sh
./build.sh --static
docker build -t bash-os:local .
./scripts/bash-os-docker
```

The image starts from `scratch` and contains bash-os, `/bin/bash` and `/bin/sh`
symlinks, basic directories, and root account records. Its commands are the
builtins compiled into your binary. There is no additional distribution userland,
CA certificate bundle, or timezone database.

The launcher mounts the current directory read/write at `/work`, starts there,
and uses your numeric user and group IDs so new files keep your ownership.
It sets `HOME=/tmp`, allocates a terminal when run interactively, and removes
the container on exit. Changes under `/work` persist on the host; other changes
are discarded. Named user lookups require account records for your numeric ID.

```sh
./scripts/bash-os-docker -c 'type ls; ls; printf "a\nb\n" | grep b'
printf 'printf "hello from bash-os\\n"\n' | ./scripts/bash-os-docker
mkdir -p ~/scripts
install -m 755 scripts/bash-os-docker ~/scripts/bash-os-docker
# From any directory:
~/scripts/bash-os-docker
```

Arguments go directly to bash-os; use `-c 'commands'` to run a command.
Set `BASH_OS_IMAGE` to use another local image tag. The launcher requires an
existing image and a local Docker daemon that can access the current directory.

## How much it saves

`bench/run.sh` runs the same POSIX scripts under three userlands — bash-os
with an empty `PATH`, busybox with its applets, and bash with the GNU tools —
and reports wall time and processes created. See `bench/README.md` for the
method and the numbers; the short version is that a script which calls a
tool per file runs an order of magnitude faster, and one long pipeline does
not.

## How it works

Bash can load a shared object at runtime with `enable -f`. In bash-os,
[`build.sh`](build.sh) compiles the selected loadables into both dynamic and
static executables.

1. The build copies each selected source into Bash's `builtins/`, adjusts
   relative includes and exposes the entry point and help text.
2. It adds the command and helper objects to `OFILES` for `libbuiltins.a`.
3. After `mkbuiltins` generates Bash's builtin table, the build adds the
   declarations and `shell_builtins[]` rows. Bash computes the count from
   the size of the table.

For injected utilities that stand in for external programs, Bash searches
PATH first. Put an executable wrapper ahead of the system directories and
a plain call, `command -v` and Bash's command hash follow that wrapper. When
PATH finds the system entry, Bash can run the corresponding builtin in
process. Native Bash builtins, such as `printf`, keep their normal priority.

Use `builtin wc` to call the builtin even when a wrapper is first on PATH.
Use `enable -n wc` to turn off that builtin in the current shell and its
subshells, and `enable wc` to restore it. A separately started Bash uses its
normal builtin table. With the builtin disabled, a missing executable gives
status 127. With it enabled, a standalone Bash-OS shell can still use its
builtin when no executable is found and the image's shim is absent.

Restricted Bash (`rbash`, `bash -r` or `set -r`) hides the compiled-in
loadables. Bash's own builtins remain available, and external commands
must be reachable through `PATH`.

`env`, `nice`, `nohup`, `xargs`, and `find -exec` run enabled builtins in a
child process, preserving literal arguments and isolating command state from
the caller. Explicit executable paths and disabled builtin names use external
command lookup.

## Layout

```
build.sh                        the build
build-deps.sh                   pinned host/target dependency libraries
build-perl.sh  build-python.sh  pinned static Perl and CPython for bashperl and bashpython
build-packages.sh               loadables as pkg packages (config/build-packages.py)
sign-packages.sh                publisher keys and signed releases (config/sign-packages.py)
config/
  versions.sh                   pinned bash source (sha256) + build number
  loadables.py                  list parser and profile resolver
  loadables.sh                  shell interface to the parser
  profiles.json                 named inclusion profiles
  dependencies.json             pinned external libraries
  helpers.json                  companion builtins, shared helpers and link libraries
  bash-loadables.list           the full set (NAME|short-doc per line)
  bash-loadables-optional.list  bashperl, bashpython and nmcli
  bash-loadables-pure.list      the curated 28-command baseline
  standalone-commands.list      utilities that follow external command lookup
loadables/                      the loadable C sources this repo carries
  common/  _jsmn/               shared headers and a vendored JSON tokenizer
  common/NAME/                  the headers of one command that has several of its own
patches/                        Changes to the GNU Bash shell
tests/
  run.sh                        full, pure, static, runtime and sanitizer checks
  loadable-parity/              per-command regressions and contract tests
  parity-debian/                Debian reference tools and catalog mappings
  parity-bash-os/               candidate image, builtin launchers and inventory
  parity-vm/                    disposable KVM, PTY/network fixtures and normative data
  bash-gnu-parity.sh DIR MODE  collect shell/GNU fixtures in separate environments
  compare-parity.py GNU BX     compare captured bytes, status and filesystem results
  profiles.py                   selection and dependency contracts
  profile-smoke.py BIN          exact injected set and manifest checksum
  cross-smoke.sh BIN            full RISC-V fixtures under QEMU
  input-lifetime.py [BIN]       mixed readers and descriptor ownership across libcs
  fuzz.sh                       bounded LDAP, image and TOML parser fuzzing
  host-smoke.sh [BIN] [LIST]    every listed name is a builtin with help text,
                                and runs with an empty PATH (stat, pax, pipes …)
  stat-parity.sh [BIN]          stat against GNU coreutils' on the same files
  cut-parity.sh [BIN]           cut against GNU coreutils' on the same inputs: every
                                option, the range-list errors, the 64 KB block edge
  wc-tail-parity.sh [BIN]       wc and tail against GNU coreutils', both locales,
                                block edges, a stream not at its start
  grep-parity.sh [BIN]          grep against GNU grep's: both dialects, every
                                flag, -w/-x, context, binary files, block edges
  sort-parity.sh [BIN]          sort against GNU coreutils, numeric and field keys
  seq-parity.sh [BIN]           seq against GNU coreutils' with the same argv words:
                                integers, floats, -w -s -f, big counts, the error cases
  rootfs-smoke.sh [STATIC-BIN]  a root filesystem of only the static binary runs
                                a script using a dozen commands (needs bwrap)
  tutorial.sh                   the tutorial's loadable, as a .so and compiled in
  regressions.py                builtin regressions in a real bash-os process
  packages.py [BIN]             package producer, signed release and pkg install
  pkg-signify.py [BIN]          pkg's signature checks and remote fetch
  pkg-data.py [BIN]             package data trees: install, verify, upgrade, refusals
  uv-builtin.py [BIN]           the uv builtin with a stand-in program
  bashpython.py [BIN]           bashpython against the CPython it embeds, compiled in or --module
  bashpython-package.py [BIN]   bashpython and its standard library as a signed package
  python-check.sh               the whole Python integration, as CI runs it
  licence-check.sh              source licences and third-party notices
  zstd-check.sh [BIN]           zstd against the host's zstd(1): round trips, interop, semantics
  util-linux-smoke.sh [BIN]     the util-linux family: help, safe operations, host parity
  system-smoke.sh [BIN]        process/system queries and temporary-file operations
  network-smoke.py [BIN]       framing, loopback transfers, subprocess failures
  terminal-smoke.py [BIN]      key decoding, pseudo-terminals, editing and replay
  terminal-sanitize.sh [BIN]   the terminal checks with instrumented modules
  misc-smoke.py [BIN]          arithmetic, scheduling, file formats and helpers
  large-smoke.py [BIN]         calculators, JSON, services, disks and tool subsets
  helper-smoke.py [BIN]        compression, SQLite, TOML, Unicode and terminal helpers
  procstat-smoke.py [BIN]      process-accounting fixtures
  final-smoke.py [BIN]         crypto, TLS, accounts, Git, protocols, images and editors
  final-sanitize.sh [BIN]      final imports and their helpers under ASan/UBSan
  gpu-smoke.py [BIN]           canvas pixels, transport fallback, input and cleanup
  gpu-sanitize.sh [BIN]        graphics and raster code under ASan/UBSan
  gpu-live.py [BIN]            optional isolated Kilix integration check
  {head-sed,fold,expand,bc,nl,pr,tac}-parity.py [BIN]
                                command parity and persistent-shell input/output
  {head-sed,fold,expand,bc,nl,pr,tac}-sanitize.sh [BIN]
                                the same focused checks under ASan+UBSan
  paste-uniq-parity.py [BIN]    record/group parity, output errors and shell state
  text-tools-parity.sh [BIN]    expand, tac, join, pr, expr, hexdump, column … vs the host's
  httpd-host.c  rngseed-host.c  zstd-host.c   ASan+UBSan unit harnesses
  grep-host.c                   grep as a program: the parity cases under ASan+UBSan
docs/anatomy-of-a-loadable.md   how a builtin is put together, with docs/tutorial/greet.c
docs/git-architecture.md        how the git builtin is put together, its locks and its order of writing
docs/loadables-status.md       complete inventory, correctness findings and benchmarks
docs/loadables-status.csv      filterable loadable status and work priorities
docs/PROVENANCE.md              where the code came from, and its licences
```

The [disposable VM harness](docs/parity-vm.md) runs terminal, network and
independent reference-data checks with recorded isolation and cleanup. The
[Bash and command parity scope](docs/parity-scope.md) lists the complete
inventory, required environment combinations and remaining coverage gaps.

For a representative Bash/GNU comparison, run the same fixture collector in
each environment, then compare the result directories on a host with Python 3:

```sh
bash tests/bash-gnu-parity.sh gnu-results gnu
out/bash-static tests/bash-gnu-parity.sh bashos-results builtins gnu-results
python3 tests/compare-parity.py gnu-results bashos-results
```

Each result directory must be new. The `builtins` mode clears `PATH`; the optional
reference directory enables live pass/fail output. For separate containers or
machines, copy the collector and reference results into the candidate environment.
The comparator checks raw output bytes (including NULs), exit status, and fixture
contents, modes, and links. Error wording may differ, but errors must produce a
diagnostic. The suite includes conventional command names, so missing GNU names
are failures even when bash-os offers related functionality under another name.
It covers representative behavior, not every Bash or GNU option. Fixtures are
confined to the result directories; after comparison, their `cases/*/tree`
directories may be removed because `tree.json` retains the captured file results.

Each catalog entry has a `loadables/NAME.c` here. The build uses the
[project adapter](config/bash-loadables.h) for Bash's core interfaces and
excludes the C sources and headers of the example loadables when unpacking
Bash. A custom command needs a local source or an explicit `EXTRA_LOADABLES`
directory.

## Licence

Original project code is MIT (`LICENSE`). Adapted sources and helpers retain
their own terms, including MIT, ISC, BSD, 0BSD, Zlib, curl, Apache-2.0,
LGPL-2.1, LGPL-2.1-or-later, GPL-2.0-or-later, GPL-3.0-or-later, Unicode terms and public-domain dedications.
The inventory in
`config/helpers.json` names each helper’s licence and notice file, and
`config/vendored-files.json` names each other vendored file the same way; see
[provenance](docs/PROVENANCE.md) for versions and adaptations.
`tests/licence-check.sh` verifies the inventory and the source notices.
See [build outputs](docs/build-profiles.md#inspecting-and-reproducing-a-selection)
for the copies shipped in executable files and images.

A built bash-os links GNU bash and is therefore distributed under the GPLv3,
whatever the loadables' own terms. Reusing an MIT wrapper also requires
following the terms of any helper libraries that it uses.
See `docs/PROVENANCE.md`.
