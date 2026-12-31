# Selecting the builtins in a binary

`./build.sh` defaults to the full collection. A profile selects which loadables
are compiled into the executable. GNU Bash's own builtins remain available in
every profile. To add a loadable that was excluded at build time, rebuild
with a different selection or load a shared object with `enable -f` in a
dynamic shell.

| Level | Profile | Injected commands | x86-64 bytes | Intended use |
|---:|---|---:|---:|---|
| 0 | `shell` | 0 | 1,593,568 | Bash without injected commands |
| 1 | `pure` | 28 | 1,845,952 | Small baseline of POSIX utilities |
| 2 | `core` | 214 | 5,429,928 | Everyday files, text processing and processes |
| 3 | `device` | 309 | 7,593,144 | Core plus Linux devices, processes and basic networking |
| 4 | `server` | 683 | 23,004,176 | Device plus services, TLS, SSH, accounts and data |
| 4 | `desktop` | 333 | 15,790,656 | Core plus editors, terminal graphics and interactive tools |
| 5 | `full` | 799 | 29,207,600 | Standard collection without the optional interpreters |

The sizes are for stripped, dynamically linked executables built from
the 0.1.12 source tree on December 26, 2026, before `whois`, `rfkill`, `xzdec` and `mesg` were added, on
Debian 13 with GCC 14.2.0, glibc 2.41 and GNU binutils 2.44. They exclude
shared libraries and separate runtime data. The static `full` executable
measured 29,997,808 bytes on the same host.
Check `bytes` in your binary's `.manifest.json` for its exact size. See
[benchmarks](../bench/README.md#profile-footprint) for the measurement
method and earlier startup and memory results.

Both `desktop` and `full` include [`ptybroker`](ptybroker.md) and `bashpoll`
for terminal sessions and descriptor readiness. If you select `screen` in a
custom list, include `ptybroker` too.

Levels 0–5 select `shell`, `pure`, `core`, `device`, `server`, and `full`.
`desktop` is an alternative to `server`. Select it by name. The definitions
in [`config/profiles.json`](../config/profiles.json) are authoritative.
For supported options and limits, see [GNU compatibility](gnu-compatibility.md)
and [clearing the terminal](clear.md).
The [loadable status table](loadables-status.md) records profile membership,
tested behavior, known limitations and individual comparison timings. Use its
[CSV](loadables-status.csv) to filter candidates before choosing an inclusion list.

```sh
./build.sh --list-profiles
./build.sh --profile core                 # out/bash-core
./build.sh --level 3 --static             # out/bash-device-static
./build.sh --profile desktop              # out/bash-desktop
./build.sh --profile full --static        # out/bash-static
```

## Commands added in 0.1.13

The `full` profile grows from 670 to 799 commands. The table lists every profile
that includes each new name. `nmcli` is optional and in none of them.

| New commands | Profiles |
|---|---|
| `addr2line`, `c++filt`, `iconvconfig`, `objcopy`, `objdump`, `parallel`, `readelf`, `strip`, `xzdec` | `core`, `device`, `server`, `desktop`, `full` |
| `dmidecode`, `hdparm`, `mtr`, `rfkill`, `tc`, `tcptraceroute`, `telnet` | `device`, `server`, `full` |
| `accessdb`, `catman`, `figlet`, `gencat`, `htop`, `lexgrog`, `locale-gen`, `localedef`, `man-recode`, `mandb`, `manpath`, `mesg`, `update-locale`, `validlocale` | `desktop`, `full` |
| `apt`, `apt-cdrom`, `apt-get`, `apt-mark`, `arping`, `blkpr`, `blkzone`, `cfdisk`, `cgdisk`, `chcpu`, `chmem`, `chpst`, `cifsiostat`, `cvtsudoers`, `debconf`, `debconf-apt-progress`, `debconf-communicate`, `debconf-copydb`, `debconf-escape`, `debconf-get-selections`, `debconf-loadtemplate`, `debconf-set-selections`, `debconf-show`, `debugfs`, `dosfsck`, `dosfslabel`, `dpkg-preconfigure`, `dpkg-reconfigure`, `e2freefrag`, `e2image`, `e2mmpstatus`, `e2undo`, `e4defrag`, `ethtool`, `fatlabel`, `fixparts`, `fsck.cramfs`, `fsck.fat`, `fsck.msdos`, `fsck.vfat`, `ftp`, `gdisk`, `git-receive-pack`, `git-shell`, `git-upload-archive`, `git-upload-pack`, `gpg`, `gpgv`, `ldconfig`, `logsave`, `lpc`, `lpq`, `lprm`, `lptest`, `lspci`, `lsusb`, `mkdosfs`, `mkfs.bfs`, `mkfs.cramfs`, `mkfs.fat`, `mkfs.msdos`, `mkfs.vfat`, `mklost+found`, `msgattrib`, `msgcat`, `msgcmp`, `msgcomm`, `msgconv`, `msgen`, `msgexec`, `msgfilter`, `msgfmt`, `msggrep`, `msginit`, `msgmerge`, `msgunfmt`, `msguniq`, `parted`, `partprobe`, `readprofile`, `recode-sr-latin`, `resizepart`, `runsv`, `runsvchdir`, `runsvdir`, `sadf`, `sar`, `scalar`, `sgdisk`, `socat`, `sudoedit`, `svlogd`, `tapestat`, `tftp`, `utmpset`, `visudo`, `wg-quick`, `xgettext`, `zic` | `server`, `full` |

0.1.14 adds none.

## Commands added in 0.1.12

The `full` profile grows from 571 to 670 commands: 100 are new, and `nano2`
is gone. The table lists every profile that includes each new name. Both `server` and `desktop` include
`core`, but only `server` also includes the entire `device` profile.

| New commands | Profiles |
|---|---|
| `arch`, `chronic`, `clear_console`, `combine`, `cpio`, `diffstat`, `dir`, `dos2unix`, `entr`, `errno`, `file-rename`, `funzip`, `ifdata`, `ifne`, `inotifywait`, `inotifywatch`, `iostat`, `isutf8`, `lckdo`, `mac2unix`, `mispipe`, `mpstat`, `nm`, `pee`, `pidstat`, `pigz`, `prename`, `pv`, `pwgen`, `ranlib`, `rename`, `size`, `sponge`, `time`, `tree`, `unix2dos`, `unix2mac`, `unpigz`, `unzip`, `vdir`, `vidir`, `vipe`, `zip`, `zipcloak`, `zipgrep`, `zipinfo`, `zipnote`, `zipsplit`, `zrun` | `core`, `device`, `server`, `desktop`, `full` |
| `capsh`, `getcap`, `getfattr`, `getpcaps`, `netcat`, `setcap`, `setfattr`, `tracepath`, `traceroute`, `traceroute6` | `device`, `server`, `full` |
| `dc`, `nawk` | `server`, `desktop`, `full` |
| `editor`, `pager`, `pico`, `select-editor`, `sensible-browser`, `sensible-editor`, `sensible-pager` | `desktop`, `full` |
| `atq`, `atrm`, `bits`, `ctstat`, `dpkg`, `dpkg-maintscript-helper`, `fdupes`, `fstab-decode`, `gettext.sh`, `gmake`, `insmod`, `lnstat`, `logrotate`, `m4`, `mkpasswd`, `modprobe`, `pldd`, `rmmod`, `rtacct`, `rtstat`, `runlevel`, `systemd-ac-power`, `systemd-detect-virt`, `systemd-escape`, `tzselect`, `update-ca-certificates`, `whois`, `zdump` | `server`, `full` |
| `factor`, `lsb_release`, `nologin`, `red` | `full` |

For a smaller build, include each command's required companions. The
[`companion_loadables` column](loadables-status.csv) lists the direct
dependencies. Follow them until the set is complete. For example,
`factor` needs `coreutils`, `nawk` needs `awk`, and `sensible-pager` needs
`pager`, which in turn needs `less`. Check the selection before compiling
with `--print-list`.

```sh
./build.sh --profile core --include factor,coreutils --print-list
./build.sh --include sensible-pager,pager,less --print-list
```

See the [changelog](../CHANGELOG.md) and [command compatibility guide](gnu-compatibility.md)
for behavior and limits.

## Exact inclusion lists

A list contains one `NAME` or `NAME|SHORT-DOC` per line. Blank lines and lines
beginning with `#` are ignored. Leading/trailing whitespace is trimmed. Names
must be unique. Help text can contain quotes, backslashes and additional `|`
characters. Inspect available names with `--list-loadables`.

```sh
printf 'cut\nseq\n' > selected.list
./build.sh --list selected.list           # exactly cut and seq; out/bash-selected
./build.sh --include cut,seq --name small # same commands; out/bash-small
```

`--list` selects an exact base instead of a profile. With `--include` or
`--include-list` alone, the base is empty. Repeated additions are deduplicated
and preserve their first position; a later help entry overrides earlier help.

```sh
./build.sh --profile core --include nano,ts --name editor
./build.sh --profile device --include-list selected.list --name appliance
./build.sh --profile full --exclude termpixel_pong --name custom
./build.sh --include-list selected.list --include wc --name counting
```

Exclusions apply after additions. Companion builtins must be selected explicitly:
for example, `nano` needs `ts`, `zstdcat` needs `zstd`, `pkill` needs `pgrep`, and
`doas` and `sudo` need each other. An incomplete or unknown selection fails
before downloading or compiling. Shared C helpers and link libraries are
selected automatically from [`config/helpers.json`](../config/helpers.json).

## Inspecting and reproducing a selection

Use `--show-config` to inspect the resolved configuration and `--print-list`
to save a reusable list. Both options skip compilation.

```sh
./build.sh --profile server --show-config
./build.sh --profile core --include nano,ts --print-list > editor.list
./build.sh --list editor.list --show-config
```

Customized selections get `out/bash-custom-HASH` unless `--name TAG` is set.
An unmodified full build uses `out/bash`; other profiles use `out/bash-PROFILE`.
`--static` appends `-static`, and cross builds add an `out/TARGET/` directory.
Each binary has four companion files.

- `.loadables.list`: its resolved, reusable inclusion list.
- `.manifest.json`: command names, helpers, libraries, target, link mode, size
  and SHA-256 digests for the binary and its source notices.
- `.manifest.txt` records the build settings and both digests.
- `.manifest.notices.txt` contains the project licence, GNU Bash's `COPYING`,
  the selected command, header and helper notices, and notices from private
  library and interpreter prefixes used by the build.

Keep this file with the binary in release archives. Supply any additional
notices for system libraries, custom inputs and separately installed data.
Both images install the text as `/usr/share/doc/bash-os/NOTICES.txt`. The
executable also carries these bytes in the non-allocated ELF section
`.bashos.notices`. To extract them from a standalone binary, use the target
toolchain's `objcopy` with a separate output file.

```sh
objcopy --dump-section .bashos.notices=NOTICES.txt out/bash /dev/null
```

Set `OBJCOPY` if the tool is not beside the target's `strip` under the
same prefix. Keep the section when repacking executables.

`python3 tests/profile-smoke.py out/bash-core` checks the binary checksum and
proves that its injected builtin set matches the manifest, with `PATH` empty.
The build cache includes the selection, sources, helper metadata, compiler,
flags and any explicit dependency prefix. A cache hit also checks the binary
checksum, companion files and the configured tree's build identity; missing
or mismatched outputs are rebuilt. The published tree's generated Makefiles
and `config.status` refer to its final location, so it remains usable after
staging is removed. Builds in one checkout serialize
through a lock; use separate worktrees for concurrent builds.

The build reads `loadables/NAME.c` for each selected command. It uses
`config/bash-loadables.h` to include Bash's core headers. Example command
sources and headers are excluded when unpacking Bash.

`EXTRA_LOADABLES="dir …"` adds your own C sources to the catalog. Use their
names in an inclusion list or `--include`. For a name in more than one
directory, the last explicit directory takes precedence. A missing source
stops the build. See the [loadable tutorial](anatomy-of-a-loadable.md).

`nmcli` is on the optional list because it is [not finished](networkmanager.md).

## Optional interpreters

The [optional list](../config/bash-loadables-optional.list) also contains
[`bashperl`](perl.md) and [`bashpython`](python.md). No profile selects them
automatically. Add either with `--include`. To build `out/bash-all` with
the full catalog and both interpreters on the host, first prepare the
static libraries required by CPython.

```sh
./build-deps.sh
./build.sh --profile full --include bashperl,bashpython --name all \
  --deps-prefix "out/deps/$(cc -dumpmachine)"
python3 tests/profile-smoke.py out/bash-all
```

Native builds prepare the pinned interpreters with `build-perl.sh` and
`build-python.sh`. For a cross build, supply the selected target runtimes
with `--perl-prefix DIR` and `--python-prefix DIR`.

The `uv` builtin belongs to `full`. It needs the
[uv executable](packages.md#uv) at runtime and works independently of
`bashpython`.

## Dependency libraries and cross builds

All builds need a C compiler, make, Python 3.9+, curl, patch, GNU binutils and
`flock`. The `shell` and `pure` profiles need no extra codec, regex, database
or TLS development libraries. The `core` and `device` profiles require PCRE2
for `grep` and zlib, bzip2, liblzma and libzstd for `pax`. The archive code
for `tar` is part of `pax`, so selecting just `pax` also requires all four
libraries. Static builds require static archives.

The `server` and `full` profiles include `crypto`. On a glibc target that
needs libcrypt. Distribution toolchains normally install it for the host. For a
cross build, use the prefix from `build-deps.sh`, which includes a pinned
static libxcrypt for glibc targets. On musl the
build detects `crypt_r` in libc and omits the extra link flag.

Selecting `jq` adds libjq and its bundled Oniguruma regex engine. Selecting
`blkid` adds libblkid for low-level probing. Selecting `file` adds libmagic
for user-supplied magic databases. By default the build downloads
the pinned sources and compiles those archives into a private target-specific
prefix under `out/builtin-deps`. Both executable types embed the archives.

For static glibc builds, `coreutils install -o/-g` resolves account names from
`/etc/passwd` and `/etc/group`, and also accepts numeric IDs. It does not load
host NSS plugins for these lookups; a missing name produces an error. Dynamic
builds retain the host's NSS lookup behavior. Static glibc builds also use
`/etc/passwd` for `ps` user lookups and display numeric IDs for unknown users.

`build-deps.sh` builds the pinned static archives listed in the dependency file.
For glibc targets that includes libxcrypt. The toolchain supplies the C library.
It additionally needs CMake and Python 3.12+. URLs and SHA-256 checksums are in
[`config/dependencies.json`](../config/dependencies.json). It installs headers,
archives, license notices and a build record into a private prefix, and refuses
to replace a nonempty prefix it did not create. Builds for the same prefix
serialize; cache hits verify the recorded installed headers and archives by
SHA-256 as well as the compiler and archive-tool selection.

```sh
# Pinned host libraries:
./build-deps.sh
./build.sh --static --deps-prefix "out/deps/$(cc -dumpmachine)"

# Target libraries, without changing the compiler's sysroot:
export CC=riscv64-unknown-linux-musl-gcc
JOBS=4 ./build-deps.sh
JOBS=4 ./build.sh --profile full --static \
  --deps-prefix out/deps/riscv64-unknown-linux-musl
bash tests/cross-smoke.sh out/riscv64-unknown-linux-musl/bash-static
```

`CC` must name a single compiler executable. Matching archive tools are derived
from a `*-gcc` name; `AR`, `RANLIB` and `STRIPTOOL` can override them. Use `--prefix DIR` for a
different dependency installation location. `CFLAGS` controls dependency builds;
`CFLAGS`, `CPPFLAGS`, `LDFLAGS_EXTRA`, `LOCAL_LIBS` and `CONFIGURE_EXTRA` also pass
through to the Bash build. `--host` and Linux configure answers are derived for
cross compilation.

On 32-bit ARM, GCC has no 128-bit integers, which some files need.
`tests/arm32-cc` compiles those with clang and all others with GCC:

```bash
export CC=$PWD/tests/arm32-cc AR=arm-linux-gnueabihf-ar \
  RANLIB=arm-linux-gnueabihf-ranlib STRIPTOOL=arm-linux-gnueabihf-strip
./build-deps.sh
./build.sh --profile full --static --deps-prefix out/deps/arm-linux-gnueabihf
QEMU_RISCV64=qemu-arm bash tests/cross-smoke.sh out/arm-linux-gnueabihf/bash-static
bash tests/arm32-numbers.sh out/arm-linux-gnueabihf/bash-static
```

On x86-64 Debian and Ubuntu, `musl-tools` is enough for a build with musl.
`tests/musl-cc` gives its compiler the kernel's headers:

```bash
export CC=$PWD/tests/musl-cc AR=ar RANLIB=ranlib STRIPTOOL=strip
./build-deps.sh
./build.sh --profile full --static --deps-prefix out/deps/x86_64-linux-musl
QEMU_RISCV64=env bash tests/cross-smoke.sh out/x86_64-linux-musl/bash-static
```

A shell built with musl differs where it asks the C library: system errors have
musl's texts, `RTMIN` is signal 35 and not 34, `strptime` has only musl's formats
(1.2.5 has no `%F`, `%s` or `%z`), `mkpasswd` only its hashes, and there are no
locales but C and C.UTF-8.

The cross test needs `qemu-riscv64`, registered RISC-V binfmt support for guest
self-execution, Python `cryptography`, and host fixture utilities. For a dynamic
executable, export `QEMU_LD_PREFIX` pointing at its target sysroot. CPU-specific
SDK code may also need `QEMU_CPU`; both variables must be exported so nested
guest execution receives the same settings. QEMU verifies userspace behavior;
it does not validate board devices or drivers.

## Automated checks

The [CI workflow](../.github/workflows/test.yml) builds every named profile and
a custom list, runs native dynamic/static behavior and sanitizer tests, builds
the pinned dependencies for a full static RISC-V executable and runs it under
QEMU, and does the same for AArch64 and 32-bit ARM, and with musl on x86-64. The native job runs
in a privileged Debian 13 container as an ordinary user, because `tests/run.sh`
compares against the commands Debian 13 ships. Tool versions on other systems
can make those comparisons fail. The workflow file lists the packages and
kernel settings the tests need.

The native job runs in eight parts at the same time. `BASHOS_TEST_SHARD=K/N bash
tests/run.sh` runs part K of N; each part needs a copy of the tree of its own.
Without the variable everything runs, one check after the other.
One job downloads the pinned sources for all the others with
`config/fetch-sources.py`, which also fills `dl/` for a build without a network.

The workflow also runs bounded fuzzing with Clang's libFuzzer, AddressSanitizer
and UndefinedBehaviorSanitizer over the LDAP BER/filter parsers, the image
decoder, TOML, packfiles and deltas — including the property that a delta this
build writes applies back to exactly what it was made from — and the git
index:

```sh
./build.sh --profile shell
FUZZ_SECONDS=60 bash tests/fuzz.sh
```

Fuzz inputs and logs remain in ignored `out/fuzz/`. Each parser gets the time
budget independently. These runs supplement deterministic regression fixtures;
they are not an exhaustive claim about malformed inputs.
