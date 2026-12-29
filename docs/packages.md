# Loadable packages

A dynamic bash-os build can load a command it was built without. `pkg`
installs the command from a signed package, and `pkg load` (or `enable -f`)
makes it a builtin in the running shell.

## What a package holds

A package is an uncompressed ustar archive named `NAME_VERSION_ARCH.pkg` with
two members:

- `MANIFEST`: `name`, `type: loadable`, `version`, `builtin`, `abi: bash-5.3`,
  `arch`, the SHA-256 of the object, a description, and the mode pkg installs
  the object with;
- `loadable/NAME.so`: the builtin as a shared object.

The package builder appends the source notices to `MANIFEST` as comment
lines. This includes notices for shared command sources, common headers
and selected helpers, plus the available notices for linked private
libraries. The installed copy lives at
`/var/lib/pkg/installed/NAME/MANIFEST`. Supply any additional licences
needed for system libraries, externally built modules and runtime data with those inputs.

The object needs no shared library but glibc's own: `libc.so.6`, `libm.so.6`
and the dynamic loader, which are present beside every dynamic bash. Linking
against them records the symbol version of each reference; an unversioned
reference binds glibc's oldest compatibility version, such as a `regexec` that
ignores `REG_STARTEND`. Everything else the builtin uses is linked into the
object: helper sources, builtins it calls, and static libraries from
`build-deps.sh`. The object binds its own symbols first, so loading it into a
shell that already has a builtin of that name replaces that builtin without
mixing code from the two. That includes a bash-os builtin compiled into the
shell, which is how `pkg load` and `claude update` upgrade it, but `pkg load`
refuses to replace one of Bash's own builtins, such as `echo`.

A package may also carry files of its own under `libexec/NAME/` and
`share/NAME/`, such as a program the builtin runs or a library it reads.
pkg installs them under `/usr/lib/bash-os/libexec/NAME` and
`/usr/lib/bash-os/share/NAME`. MANIFEST declares each file with its permission
bits and SHA-256:

```
data: share/NAME/lib/os.py 0644 SHA256
```

Every file in those trees must be declared, and every declared file present
with the same mode and content; links, setuid bits and paths outside the two
trees are refused. Install writes each tree beside the old one and swaps it
in, so an upgrade leaves no stale files and a failed install leaves the old
tree in place. `pkg remove` deletes the trees with the loadable, and
`pkg verify NAME` reports missing, extra and changed files.

Packages load only into dynamic executables built for the same architecture,
with glibc, from the same Bash release. A static executable cannot load shared
objects at all. `pkg load` on a static executable refuses before it opens a
package, and reports that this executable is static and cannot load shared
objects.

## Building packages

```sh
./build.sh --profile shell       # the smallest dynamic bash: out/bash-shell
./build-deps.sh                  # pinned static PIC libraries
./build-packages.sh              # every command -> out/packages/x86_64/
./build-packages.sh --out out/examples dir factor sensible-pager
```

`build-packages.sh` uses this repository's command sources, adapter and
flattened helpers. It compiles them against the Bash tree the last build
left behind (`--tree`), which must come from a dynamic build for the same
target. `./build.sh --profile shell` restores that tree when it is missing or
a different build has replaced it.

The last example builds three packages for [commands added in
0.1.12](build-profiles.md#commands-added-in-0112). The `dir` module links
the code it calls from `ls`, and `factor` links code from `coreutils`.
Loading either module enables just the requested command.
`sensible-pager` looks up a command at runtime. Make sure it can run
`$PAGER`, `pager` or `more`. Use a separate `--out` directory for a subset
because each run replaces the packages and index in its output directory.

Static libraries linked into an object must be position-independent. Debian's
`libbz2.a` is not, so commands that use bzip2 link the pinned copy. When the
dependency prefix has no `libbz2.a`, `build-packages.sh` builds one under
`out/builtin-deps`, as it does for the private libraries of `jq`, `blkid` and
`file`.

An object is packed only after two gates:

1. every strong undefined symbol is defined by `out/bash-shell` (`--bash`), by
   a library it needs, or by its program interpreter, and every reference to
   glibc carries a symbol version. Checking against the smallest build means a
   package that passes loads into every dynamic profile;
2. that bash loads the object with `enable -f`, and `type -t` reports a
   builtin.

A source that defines no `NAME_struct` (`wc.c`, for one, registers
`bashwc_struct`) gets the entry that `build.sh`'s builtin table gives it: its
`NAME_builtin`, its `NAME_doc`, and the short help from
`config/bash-loadables.list`.

`bashclear` and `clear` are independent packages backed by the same shared
implementation. Either loads in a plain dynamic Bash without its sibling or
`tput`; see [clearing the terminal](clear.md).

The output directory receives the packages, an unsigned `INDEX` with one
`pkg-loadable-v1` record per package, and `build-report.tsv` with each
command's object size or failure reason. The exit status is 1 if any command
failed. The version defaults to the date of the HEAD commit; `--version`
overrides it. With the same sources, compiler and version, the packages and
the INDEX are identical byte for byte.

`--data NAME=DIR` adds `DIR/libexec/NAME/` and `DIR/share/NAME/` to NAME's
package, which is then xz-compressed. Data paths cannot contain whitespace or
control characters, and every directory boundary must be a real directory.
Names may also come from
`config/bash-loadables-optional.list`, which the default catalog leaves out.

For another architecture, set `CC` as for `build.sh`, and pass `--runner` with
a command that runs the target's executables, such as qemu-user with the
target's library directory.

## uv

The `full` profile already includes the `uv` builtin. It runs a separate
executable at `/usr/lib/bash-os/libexec/uv/uv` by default. The optional
`uv` package supplies both the loadable module and upstream's static
executable, pinned by version and SHA-256 in `config/uv.json`.

```sh
python3 config/fetch-uv.py x86_64 --out out/uv/x86_64    # checks the pinned SHA-256
./build-packages.sh --data uv=out/uv/x86_64 uv
```

The fetcher stages a complete replacement and refuses an output directory
that contains files outside its uv data tree.

After `pkg install uv` and `pkg load uv`, the builtin runs
`/usr/lib/bash-os/libexec/uv/uv` as the shell runs an external command: with
the exported variables, default SIGINT and SIGQUIT, and uv's exit status. It
works with an empty `PATH`. uv runs as its own process because its entry
point assumes a fresh process that has started no threads. It exits 127, and
says to install it, when the program is missing. uv is licensed MIT or
Apache-2.0.

## bashpython

The optional `bashpython` package holds `bashpython.so`, with CPython and its
native modules linked in, and the standard library under
`share/bashpython/`, where the module finds it relative to its own location.
First prepare the dynamic shell and static libraries described in
[Building packages](#building-packages). Then link the module and pass it to
the package builder with `--prebuilt` for the same checks.

```sh
./build-python.sh
python3 config/build-python-loadable.py
./build-packages.sh --prebuilt bashpython=out/bashpython.so \
  --data bashpython=out/python/$(cc -dumpmachine)/data bashpython
```

See [Python inside Bash](python.md) for what the module does and does not
provide.

## bashperl

The optional `bashperl` package holds `bashperl.so`, with Perl and its
standard native extensions linked in, and Perl's library files under
`share/bashperl/`. Perl's default module path is the absolute prefix chosen
when Perl is built, so the private installation is built for the path the
package installs to, `/usr/lib/bash-os/share/bashperl`. That path must be
writable during the build; a mount namespace or a container is enough. The
module is linked by `config/build-perl-loadable.py`, so `--prebuilt` hands it
to the same gates:

```sh
./build.sh --profile shell
./build-perl.sh --prefix /usr/lib/bash-os/share/bashperl
python3 config/build-perl-loadable.py --perl-prefix /usr/lib/bash-os/share/bashperl \
  --static-libcrypt /usr/lib/x86_64-linux-gnu/libcrypt.a --static-libcrypt-sha256 HEX_DIGEST
mkdir -p out/bashperl-data/share/bashperl
cp -a /usr/lib/bash-os/share/bashperl/lib /usr/lib/bash-os/share/bashperl/share \
  out/bashperl-data/share/bashperl/
find out/bashperl-data \( -name '*.a' -o -name '*.o' \) -delete
strip --strip-unneeded -o out/bashperl-stripped.so out/bashperl.so
./build-packages.sh --prebuilt bashperl=out/bashperl-stripped.so \
  --data bashperl=out/bashperl-data bashperl
```

The two `--static-libcrypt` options are needed when Perl's link flags name
`-lcrypt`; [Perl inside Bash](perl.md) describes them. The data tree leaves
out the prefix's `bin/`, its static archives and its objects, which only a
build uses.

The package runs Perl modules only when it is installed at the default root.
Under `pkg install --root DIR` the builtin still loads and runs plain
programs, but `use POSIX` and every other module fail with `Can't locate`,
because Perl searches the compiled path. Name that copy's
`share/bashperl/lib/5.44.0` with `-I` or `PERL5LIB` to use it.

## Signing a release

```sh
./sign-packages.sh keygen ~/keys bash-os-2026    # once: .pub and .sec
./sign-packages.sh release --key ~/keys/bash-os-2026.sec \
  --out out/release out/packages/x86_64 out/packages/aarch64
```

Keys are in signify format. The secret key has no passphrase and is written
with mode 0600, so keep it on the machine that signs, never in a repository or
a CI secret. `release` checks every package against the SHA-256 in its INDEX,
then prepares a new directory with:

- each package and its signature, `NAME_VERSION_ARCH.pkg.sig`;
- one `INDEX` covering every architecture, and `INDEX.sig`;
- `SHA256SUMS`.

The directory is published only after every package and signature succeeds;
a failure leaves no partial release. Package filenames must agree with their
INDEX name, version and architecture.

A GitHub release holds at most 1000 assets, and every package for three
architectures, with signatures, needs about 1700. So bash-os publishes each
architecture's packages as a release of its own, and a rolling release named
`packages` holds only the signed INDEX:

```sh
./sign-packages.sh release --key ~/keys/bash-os-2026.sec --out out/release \
  --asset-url 'https://github.com/itsmygithubacct/bash-os/releases/download/packages-{version}-{arch}' \
  out/packages/x86_64 out/packages/aarch64 out/packages/riscv64
```

With `--asset-url`, each INDEX record names its package and signature by
absolute URL, and they go in one directory per version and architecture.
Upload `out/release/VERSION-ARCH` as release `packages-VERSION-ARCH`, then
replace `INDEX`, `INDEX.sig` and `SHA256SUMS` in release `packages`. pkg
refuses an INDEX until its matching `INDEX.sig` is in place, so a
half-finished upload is never trusted. Package directories from an earlier
snapshot can be signed again alongside new ones: their records keep pointing
at the release already published, and only the new directories need
uploading. Without `--asset-url`, nothing is nested, and the directory can be
served as a repository as it is.

## Installing

pkg trusts the bash-os publisher key, and its successor for rotation, with no
configuration: both are compiled in. It also trusts any `.pub` file in
`/etc/bashsignify/trusted` (or `$BASHSIGNIFY_TRUSTED_KEYS_DIR`). Key numbers
listed in `/etc/bashsignify/revoked-keys` are refused, the built-in keys
included.
`$BASHSIGNIFY_REVOKED_KEYS` can select another revocation list. A missing list
is allowed; errors opening or reading an existing list refuse the signature.
The `-A` option permits an absent signature, but still refuses invalid
signatures and signature-file lookup errors.

With no `/etc/pkg/sources.list`, pkg uses the bash-os releases,
`https://github.com/itsmygithubacct/bash-os/releases/download/packages`:

```sh
pkg update --remote    # fetch the INDEX and check INDEX.sig
pkg install awk        # fetch the package and check its signature and object
pkg load awk           # enable it in this shell
```

`pkg update` downloads only the signed INDEX; `pkg install` then downloads
the one package it needs and keeps it only if its SHA-256 matches the INDEX.
`pkg fetch` downloads every package for the machine's architecture in
advance, for installing without a network later.

To use other repositories, list their URLs in `/etc/pkg/sources.list`, one per
line. `https://` sources need `--remote`, and `http://` sources need
`--remote-insecure`; a line may instead begin with `remote` or
`remote-insecure`. Downloads follow redirects, as release hosting sends them
to a storage host, and every INDEX and package is still checked against its
signature.

## Tests

`tests/packages.py` builds thirteen packages twice and compares the bytes, checks
that the producer and the signer refuse bad input, serves a signed release
over HTTP, and installs every package with an empty `PATH`. It then runs each
builtin in `out/bash-shell` and compares the output with the same builtin
compiled into `out/bash`. `tests/pkg-signify.py` covers pkg's signature,
trust, revocation and dependency checks. `tests/pkg-data.py` installs,
verifies, upgrades and removes a package with data trees, and checks that
archives whose data disagrees with MANIFEST are refused. `tests/run.sh` runs
all three.
`tests/pkg-trust.py` checks missing, unreadable and invalid trust-file paths,
including unsigned-install handling and recovery in the same shell.

`base64`, `sha256sum`, `gzip`, and `tar` also have standalone packages. The
`tar` package includes the shared `pax` code and links zlib, bzip2, liblzma
and libzstd. You can load it without enabling `pax` separately.
See [GNU compatibility](gnu-compatibility.md) for option coverage.
