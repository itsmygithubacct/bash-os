# Provenance

## Sources

bash-os is assembled from these sources:

- **GNU Bash 5.3** (GPL-3.0-or-later) and official patches 001–020 are
  pinned by SHA-256 in [`config/versions.sh`](../config/versions.sh).
  The shell provides the API used by our
  [MIT adapter](../config/bash-loadables.h).
  The build excludes source and header files from Bash's example loadables.
  Every command in the [catalog](loadables-status.md#full-catalog) has a
  source here. An explicit `EXTRA_LOADABLES` directory can supply overrides.
- **An upstream bash-os loadables collection** (MIT, "bash_linux contributors").
  The busybox-replacement loadables — `ls cp mv find sed sort grep ip ps pax`
  and the rest — and the injection technique originate there. This repo carries
  a curated subset, with the injector-visible symbols renamed from `bashNAME` to
  the real command name so an empty-`PATH` script resolves them.
- **Loadables written for the `lichee-nano-bashos` appliance** (MIT), generic
  enough to belong here: `httpd` (an HTTP server primitive), `rngseed` (credits
  a saved kernel random seed), `rtspcat` (an RTSP/RTP H.264 client),
  `reboot`/`halt`/`poweroff`/`chown`/`chgrp`.
- **Written for bash-os** (MIT): `stat`, a clean-room implementation of the
  GNU coreutils stat(1) surface (format directives, default and terse layouts,
  `--printf`, `-L`, birth time via statx) plus a small `-A NAME` array load.
  `tests/stat-parity.sh` holds it to byte-identical output with coreutils 9.7.
  It replaces bash's own GPL stat loadable in every variant, including the
  pure list. Its quoting comes from `common/gnu-quotearg.h`, as does that of `ls`
  and `paste`.
- **Written anew for bash-os** (MIT): `ls`, with `dir` and `vdir`, and
  `common/gnu-quotearg.h`, by a language model, from general knowledge of these
  commands and from what Debian's `ls` and `stat` print. No GNU source was opened
  for it, parts whose origin was in doubt were written again, and a comparison
  with the source of coreutils 9.7 finds only names and tables in common. They
  replace files that followed GNU coreutils.
- **Written for bash-os** (MIT): `cut`, the coreutils cut(1) surface — `-b`,
  `-c` (bytes, as GNU's), `-f`, `-d`, `-s`, `-z`, `--complement`,
  `--output-delimiter` (empty means NUL), the long options and their
  prefixes, options after the operands, the range-list grammar and every
  one of its errors, and the whole input as one record when the delimiter
  is the line delimiter (`cut -d $'\n' -f2`) — reading in 64 KB blocks with
  `memchr`, plus the `-a ARRAY` extension that bash's own loadable
  documents. `tests/cut-parity.sh` holds it to byte-identical output and
  status with coreutils 9.7, including unterminated `-z` records. It
  replaces bash's GPL cut loadable in every variant,
  including the pure list: on a 423 KB file the stock one took 8 ms per
  pass, GNU's 2.4 ms, this 1 ms.
- **Written for bash-os** (MIT): `seq`, a clean-room implementation of the GNU
  coreutils seq(1) surface — `[-w] [-s STRING] [-f FORMAT] [FIRST [INCREMENT]]
  LAST`, the precision and equal-width rules, the value one step past LAST
  that rounds to it, the same exit status on a bad number, a zero step or a
  bad format. Integers are counted on a decimal string and written a 64 KB
  block at a time, which is what makes `for i in $(seq N)` fast; floats go
  through the printf format coreutils would use. `tests/seq-parity.sh` holds
  it to byte-identical output and exit status with coreutils 9.7. It replaces
  bash's own GPL seq loadable in every variant, including the pure list.
- **Written for bash-os** (MIT), with parts of Zstandard 1.5.7 (BSD-3-Clause):
  `zstd` and `zstdcat`, over the linked libzstd, so compression also works in
  static executables. Listing, compression options, dictionary training and the
  limits of file lists and benchmarks are adapted from its programs, with the
  notice in `loadables/zstd.c`. `BASHOS_ZSTD_LIB` optionally loads a compatible
  shared library at first use; an unavailable override fails cleanly.
  `tests/zstd-check.sh` checks them against the host's zstd both ways;
  `tests/zstd-host.c` runs the buffer paths under the sanitizers.
- **Written for bash-os** (MIT): `lz4`, over the vendored liblz4. Its options and
  messages follow what Debian's program does; the source of that program, which
  is under the GPL, was not used.
- **Written for bash-os** (MIT): `ptx`, the permuted index: GNU and
  traditional (-G) modes, field fitting with head/tail wrapping and the
  truncation flag, dumb, roff and TeX output, -A/-r references and the -i,
  -o, -b, -W and -S word and context controls. Written from the coreutils
  manual's description of ptx and checked case by case against GNU ptx
  output; regexes are Emacs syntax translated to POSIX ERE.
- **Written for bash-os** (MIT): `numfmt`, the numfmt command on its own.
  It runs the code of `coreutils numfmt`, moved into
  `loadables/common/numfmt-core.h` so both build from one source, and is
  checked against GNU numfmt 9.7 by `tests/loadable-parity/regressions/numfmt.json`.
- **Written for bash-os** (MIT): `basenc`, base64, base64url, base32,
  base32hex, base16, base2 (both bit orders) and Z85 in both directions.
  Written from RFC 4648, the ZeroMQ Z85 specification and the observed
  behaviour of GNU basenc 9.7, compared case by case, including randomized
  invalid input, by `tests/loadable-parity/regressions/basenc.json`.
- **Written for bash-os** (MIT): `xxd`, hex, bits, little-endian, plain
  and C-array dumps and their reversal. Written from the observed behaviour
  of Debian's xxd 2024-12-07, compared case by case, including about 850
  randomized option combinations, by `tests/loadable-parity/regressions/xxd.json`;
  no xxd source was read or copied. `sum`, `sha1sum`, `sha224sum`, `sha384sum`,
  `sha512sum`, `b2sum` and `base32` reuse the cksum, sha256sum and basenc
  code, with the digests from the bundled mbedTLS and Monocypher sources.
- **Written for bash-os** (MIT): `ramdisk`, RAM-backed storage for an init:
  `setup` mounts /run, /run/lock, /dev/shm, /dev/mqueue and (`--tmp`) /tmp,
  leaving whatever is already mounted, and `list`, `create`, `resize`,
  `remove` and `zram` manage tmpfs mounts and zram devices. Written from the
  Linux man pages (mount(2), umount(2), statfs(2), tmpfs(5), mq_overview(7),
  shm_overview(7), proc_pid_mountinfo(5)), the kernel's zram documentation
  and observed kernel behaviour, in the style of `bashmount` and `mkswap`;
  no util-linux, systemd or kernel source was read. `tests/ramdisk-smoke.py`
  mounts for real in a private user namespace.

## Licences, file by file

`bashperl.c` and `_perl` are new MIT implementations using Perl's public
embedding API, studied alongside GNU Bash's `examples/loadables/perl` and
Perl's `perlembed` documentation. No upstream interpreter source is vendored
in the project. `config/perl.json` pins Perl 5.44.0, downloaded and built in a
private prefix with its original `Artistic` and `Copying` notices. The static
embedding archives redirect C environment API references to the wrapper's
private environment because Bash exports versions that mutate shell variables.
The standard native extension registrations are generated from Perl's build
configuration. See [Perl inside Bash](perl.md).

The build reads `config/vendored-files.json` to collect source notices.
For an inline notice, `notice_lines` counts complete lines from the start
of the file, including every applicable copyright and disclaimer. The
`notice_sha256` field pins those exact bytes. A separate licence file for
the combined regex header follows its original copyright blocks. Review
the extracted text before updating a digest. The [build guide](build-profiles.md)
describes the binary and text copies.

| Files | Licence |
|---|---|
| command sources and `loadables/common/` except the entries below and the v2 kernel ABI mirrors | MIT (`LICENSE`) |
| `loadables/common/sed-regex.h` | LGPL-2.1-or-later, GNU sed 4.9 gnulib regex; notice `docs/sol-sed-regex-LGPL-2.1.txt`; registered in `config/vendored-files.json` |
| `loadables/ls.c` | MIT, project code with GPL-3.0-or-later parts that follow GNU coreutils 9.7 (src/ls.c); notice `loadables/common/COPYING.GPL-3.0.txt`; registered in `config/vendored-files.json` |
| `loadables/bc.c` | MIT, project code with GPL-3.0-or-later parts that follow GNU bc 1.07.1 (bc/libmath.b); notice `loadables/common/COPYING.GPL-3.0.txt`; registered in `config/vendored-files.json` |
| `loadables/prlimit.c` | MIT, project code with GPL-2.0-or-later parts that follow util-linux 2.41 (sys-utils/prlimit.c); notice `loadables/common/COPYING.GPL-2.0.txt`; registered in `config/vendored-files.json` |
| `loadables/git.c` | MIT, project code with LGPL-2.1-or-later parts that follow GNU C Library (string/strverscmp.c); notice `docs/sol-sed-regex-LGPL-2.1.txt`; registered in `config/vendored-files.json` |
| `loadables/sed.c` | MIT, project code with LGPL-2.1-or-later parts that follow GNU C Library (string/strverscmp.c); notice `docs/sol-sed-regex-LGPL-2.1.txt`; registered in `config/vendored-files.json` |
| `loadables/fstrim.c` | MIT, project code with LGPL-2.1-or-later parts that follow util-linux 2.41 (lib/match.c); notice `docs/sol-sed-regex-LGPL-2.1.txt`; registered in `config/vendored-files.json` |
| `loadables/pidof.c` | MIT, project code with GPL-2.0-or-later parts that follow sysvinit 3.14 (src/killall5.c); notice `loadables/common/COPYING.GPL-2.0.txt`; registered in `config/vendored-files.json` |
| `loadables/bsdgames.c` | MIT, project code with BSD-3-Clause parts that follow bsd-games 2.17; notice `loadables/common/COPYING.bsd-games.txt`; registered in `config/vendored-files.json` |
| `loadables/diffstat.c` | MIT, project code with parts adapted from diffstat 1.67 by Thomas E. Dickey; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/fdupes.c` | MIT, project code with parts adapted from fdupes 2.3.2 by Adrian Lopez; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/terminfo-expand.h`, `loadables/common/terminfo-source.h`, `loadables/common/terminfo-check.h`, `loadables/common/terminfo-print.h`, `loadables/common/terminfo-compare.h`, `loadables/tabs.c` | MIT, project code with parts adapted from ncurses 6.5 by Thomas E. Dickey and the Free Software Foundation, under the MIT licence of ncurses; notices at the start of the files; registered in `config/vendored-files.json` |
| `loadables/ncdu.c` | MIT, project code with parts adapted from ncdu 1.22 by Yorhel; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/column.c` | MIT, project code with BSD-3-Clause parts adapted from OpenBSD column.c 1.27 and col.c 1.21, FreeBSD column.c and col.c; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/hexdump.c` | MIT, project code with BSD-3-Clause parts adapted from OpenBSD hexdump display.c 1.25; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/look.c` | MIT, project code with BSD-3-Clause parts adapted from OpenBSD look.c 1.27; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/rev.c` | MIT, project code with BSD-3-Clause parts adapted from OpenBSD rev.c 1.16; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/ul.c` | MIT, project code with BSD-3-Clause parts adapted from FreeBSD ul.c; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/ssh-options.h` | MIT, project code with ISC AND BSD-3-Clause parts adapted from OpenSSH 10.0p1 (misc.c, ISC; openbsd-compat/fmt_scaled.c, BSD-3-Clause); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/sftp-session.h` | MIT, project code with ISC parts adapted from OpenSSH 10.0p1 (sftp.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/sftp-client.h` | MIT, project code with ISC parts adapted from OpenSSH 10.0p1 (sftp.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/less.c` | MIT, project code with BSD-2-Clause parts adapted from less 668 (Less License); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/lesskey.h` | MIT, project code with BSD-2-Clause parts adapted from less 668 (lesskey_parse.c, Less License); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/lesskey.c` | MIT, project code with BSD-2-Clause parts adapted from less 668 (lesskey.c, Less License); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/lessecho.c` | MIT, project code with BSD-2-Clause parts adapted from less 668 (lessecho.c, Less License); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/ping.c` | MIT, project code with BSD-3-Clause parts adapted from ping of iputils 20240905 (ping.c, ping_common.c, ping6_common.c, node_info.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/nc-debian.h` | MIT, project code with BSD-3-Clause parts adapted from OpenBSD netcat 1.229 (netcat.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/xz.c` | MIT, project code with 0BSD parts adapted from XZ Utils 5.8.1 (src/xz); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/xzdec.c` | MIT, project code with 0BSD parts adapted from XZ Utils 5.8.1 (src/xzdec/xzdec.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/cal.c` | MIT, project code with BSD-2-Clause parts adapted from ncal 12.1.8 of Debian (ncal.c, calendar.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/mail/mail-read.h` | MIT, project code with BSD-3-Clause parts adapted from bsd-mailx (list.c, OpenBSD 1.20); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/script-log.h` | MIT, project code with BSD-3-Clause parts adapted from FreeBSD script.c; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/logger.c` | MIT, project code with BSD-3-Clause parts adapted from OpenBSD logger.c 1.19; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/mesg.c` | MIT, project code with BSD-3-Clause parts adapted from OpenBSD mesg.c 1.18; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/whereis.c` | MIT, project code with BSD-2-Clause parts adapted from FreeBSD whereis.c; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/file.c` | MIT, project code with BSD-2-Clause parts adapted from file 5.46 (src/file.c, file_opts.h, funcs.c, encoding.c and rules of magic/Magdir); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/curl.c` | MIT, project code with curl parts adapted from curl 8.14.1 (lib/urlapi.c, curl_range.c, http.c, parsedate.c, file.c, transfer.c, hostip.c, url.c and src/tool_urlglob.c, tool_getparam.c, tool_parsecfg.c, tool_writeout.c, tool_operate.c, tool_paramhlp.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/jq.c` | MIT, project code with parts adapted from jq 1.7.1 (src/main.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/cron.c` | MIT, project code with ISC parts adapted from OpenBSD cron (do_command.c 1.63, database.c 1.38, cron.c 1.82); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/crontab.c` | MIT, project code with ISC parts adapted from OpenBSD cron (crontab.c 1.97); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/cron-table.h` | MIT, project code with ISC parts adapted from OpenBSD cron (env.c 1.34, misc.c 1.72); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/zstd.c` | MIT, project code with BSD-3-Clause parts adapted from Zstandard 1.5.7 (programs/fileio.c, zstdcli.c, dibio.c, util.c and benchzstd.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/strace.c` | MIT, project code with BSD-3-Clause parts adapted from strace 4.25 (basic_filters.c, filter_qualify.c, pathtrace.c, strace.c, ioctl.c, poll.c, io.c, net.c, msghdr.c, flock.c and print_struct_stat.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/pigz.c` | MIT, project code with Zlib parts adapted from pigz 2.8 (pigz.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/gzip-lzw.h` | MIT, project code with Zlib parts adapted from pigz 2.8 (unlzw in pigz.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/capsh.c` | MIT, project code with BSD-3-Clause parts adapted from libcap 2.75 (progs/capsh.c, libcap/cap_proc.c and libcap/cap_text.c), taken under its BSD licence; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/getcap.c` | MIT, project code with BSD-3-Clause parts adapted from libcap 2.75 (progs/getcap.c), taken under its BSD licence; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/setcap.c` | MIT, project code with BSD-3-Clause parts adapted from libcap 2.75 (progs/setcap.c and libcap/cap_file.c), taken under its BSD licence; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/getpcaps.c` | MIT, project code with BSD-3-Clause parts adapted from libcap 2.75 (progs/getpcaps.c and libcap/cap_text.c), taken under its BSD licence; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/capsh-doc.h` | MIT, project code with BSD-3-Clause parts adapted from libcap 2.75 (progs/capshdoc.c and progs/capsh.c), taken under its BSD licence; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/cap-text.h` | MIT, project code with BSD-3-Clause parts adapted from libcap 2.75 (libcap/cap_alloc.c and libcap/cap_text.c), taken under its BSD licence; notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/doas-check.h` | MIT, project code with ISC parts adapted from OpenDoas 6.8.2 (parse.y and doas.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/sudo-cli.h` | MIT, project code with ISC parts adapted from sudo 1.9.16p2 (src/parse_args.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/sudo-env.h` | MIT, project code with ISC parts adapted from sudo 1.9.16p2 (plugins/sudoers/env_pattern.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/sudo-list.h` | MIT, project code with ISC parts adapted from sudo 1.9.16p2 (plugins/sudoers/display.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/visudo-check.h` | MIT, project code with ISC parts adapted from sudo 1.9.16p2 (toke.l, gram.y, defaults.c, timeout.c and gentime.c in plugins/sudoers); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/dos2unix.c` | MIT, project code with BSD-2-Clause parts adapted from dos2unix 7.5.2 (common.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/entr.c` | MIT, project code with ISC parts adapted from entr 5.7 (entr.c and status.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/figlet.c` | MIT, project code with BSD-3-Clause parts adapted from FIGlet 2.2.5 (figlet.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/last.c` | MIT, project code with BSD-2-Clause parts adapted from wtmpdb 0.73.0 (src/wtmpdb.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/login-list.h` | MIT, project code with BSD-2-Clause parts adapted from wtmpdb 0.73.0 (src/wtmpdb.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/dig.c` | MIT, project code with ISC parts adapted from BIND 9.10.8 (bin/dig/dig.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/host.c` | MIT, project code with ISC parts adapted from BIND 9.10.8 (bin/dig/host.c, usage lines); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/nslookup.c` | MIT, project code with ISC parts adapted from BIND 9.10.8 (bin/dig/nslookup.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/dns-lookup.h` | MIT, project code with ISC parts adapted from BIND 9.10.8 (bin/dig/dighost.c and bin/dig/host.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/zip.c` | MIT, project code with Info-ZIP parts adapted from Zip 3.0 (zip.c and fileio.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/zipsplit.c` | MIT, project code with Info-ZIP parts adapted from Zip 3.0 (zipsplit.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/unzip.c` | MIT, project code with Info-ZIP parts adapted from UnZip 6.0 (unzip.c, zipinfo.c and process.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/zip-tool.h` | MIT, project code with Info-ZIP parts adapted from Zip 3.0 (zipcloak.c, zipnote.c, zipsplit.c and fileio.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/unzip/zip-show.h` | MIT, project code with Info-ZIP parts adapted from UnZip 6.0 (zipinfo.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/unzip/zip-extract.h` | MIT, project code with Info-ZIP parts adapted from UnZip 6.0 (extract.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/bzip2.c` | MIT, project code with bzip2-1.0.6 parts adapted from bzip2 1.0.8 (bzip2.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/bzip2recover.c` | MIT, project code with bzip2-1.0.6 parts adapted from bzip2 1.0.8 (bzip2recover.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/ssh-keygen.c` | MIT, project code with SSH-OpenSSH AND BSD-2-Clause parts adapted from OpenSSH 10.0p1 (ssh-keygen.c, sshkey.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/ssh-certificates.h` | MIT, project code with SSH-OpenSSH AND ISC parts adapted from OpenSSH 10.0p1 (ssh-keygen.c, addrmatch.c, krl.c, sshsig.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/ssh-add.c` | MIT, project code with SSH-OpenSSH AND BSD-2-Clause parts adapted from OpenSSH 10.0p1 (ssh-add.c, authfd.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/ssh-agent.c` | MIT, project code with SSH-OpenSSH AND BSD-2-Clause parts adapted from OpenSSH 10.0p1 (ssh-agent.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/sshd.c` | MIT, project code with SSH-OpenSSH AND BSD-2-Clause parts adapted from OpenSSH 10.0p1 (servconf.c, auth2.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/ssh/ssh-config.h` | MIT, project code with ISC AND SSH-OpenSSH parts adapted from OpenSSH 10.0p1 (misc.c, addr.c, addrmatch.c, readconf.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `loadables/common/ssh/ssh-client.h` | MIT, project code with SSH-OpenSSH AND BSD-2-Clause parts adapted from OpenSSH 10.0p1 (ssh.c, sshconnect.c, clientloop.c); notice at the start of the file; registered in `config/vendored-files.json` |
| `_ptybroker` native client and service | MIT, original project code |
| `_perl` embedding and environment helpers | MIT, original project code |
| `_git` object, index and pack library | MIT, original project code; git's formats implemented from their published descriptions, with no code from git |
| `_jsmn`, `_bl_key`, `_bl_screen`, `_bl_proc`, `_tomlc17` helpers | MIT, per-tree notices |
| `_libgrapheme` | ISC, per-tree notice |
| `_sqlite` | Public domain, upstream disclaimer retained |
| `_sqlite_shell` | Public domain, upstream disclaimer retained |
| `_mbedtls` | Apache-2.0, selected from the upstream dual licence |
| `_libssh` | LGPL-2.1, source notices retained |
| `_monocypher` | BSD-2-Clause OR CC0-1.0 |
| `_lz4` | BSD-2-Clause, liblz4 1.10.0 library only (not the GPL-2 CLI); `LICENSE.txt` retained |
| `_sha1dc`, `_bashauth`, `_bashos_authcrypto`, `_stb` | MIT, per-tree notices |
| `_md4` | Public-domain dedication with BSD fallback notice |
| `_tree_sitter` | MIT with Unicode/ICU notices for bundled Unicode headers |
| `_ts_bash`, `_ts_json`, `_ts_toml`, `_ts_markdown`, `_ts_markdown_inline` | MIT, per-grammar notices |
| `tests/*.c`, `build.sh`, `config/` | MIT |
| `config/bash-loadables.h` and the command replacements below | MIT |
| `loadables/common/_bashos_auth_v2_uapi.h`, `_bashos_privcmd_v2_uapi.h`, `_bashos_audit_v2_uapi.h` | GPL-2.0-only WITH Linux-syscall-note, userspace mirrors of the kernel module's v2 ABI |
| `kernel/bashos-auth/` module, authority sources, `Kconfig` and `Makefile`s, KUnit tests | GPL-2.0-only (`kernel/bashos-auth/COPYING`), original project code |
| `kernel/bashos-auth/uapi/linux/bashos_*_v2.h`, `authority/v2/protocol.h`, `executor-protocol.h`, `test-uapi.h` | GPL-2.0-only WITH Linux-syscall-note |
| `kernel/bashos-auth/uapi/linux/bashos_auth.h`, the userspace tests (`tests/abi_check.c`, `abi_map.c`, `device_test.c`, `authority/tests/device_boundary.c`) and the native userspace helpers `authority/v2/executor.c` and `verifier.c` | MIT |

The project sources carry an MIT marker. Vendored helpers retain their original
notices and are registered in `config/helpers.json`. Other vendored files are
registered in `config/vendored-files.json`. `tests/licence-check.sh`
checks all C/header/data files and rejects unregistered helper trees. The
combined executable remains governed by Bash's GPL-3.0-or-later licence.

The experimental `/dev/bashos-auth` module in `kernel/bashos-auth/` is a
separate work under GPL-2.0-only, the licence of the kernel it is built against.
It is not linked into the bash-os executable. Builtins reach it
only through its ABI headers, whose Linux-syscall-note permits userspace use.
`tests/licence-check.sh` requires an SPDX identifier on every module source,
header, `Kconfig` and `Makefile`.

## The util-linux family (imported 2026-09-06)

Twenty-five loadables taken from the upstream collection in one batch, renamed
`bashNAME` → `NAME` where prefixed (injector-visible symbols and the command
name in its own strings; internal helpers keep their names), each given an
SPDX line:

`flock setsid ionice blockdev ipcmk ipcctl chattr lsattr mkswap swapon swapoff
wipefs fincore fsfreeze losetup dmsetup getfacl setfacl fstrim prlimit hwclock
renice taskset chrt uclampset`

All plain libc plus Linux headers: no helper tree, no external library, no new
build dependency. `flock` is the one that most wants to be a builtin — `flock -x 9`
locks the descriptor the calling shell opened with `exec 9>lockfile`, which a
forked `flock` cannot do. Fixed on the way in, both found by checking against
the host's util-linux and by `gcc -fanalyzer`:

- `ionice`: a query printed the bare class name for `none` as well as `idle`;
  util-linux prints the priority for every class but `idle` (`none: prio 0`).
- `hwclock`: the adjtime writer skipped its `fclose` when the `fprintf` failed,
  leaking the stream on that path.

Known differences from util-linux, left as they are (these are subsets, not
reimplementations): `prlimit` lays its columns out differently, and `ipcctl` refuses removals by
default policy. Focused parity checks now cover the `lsattr` flag layout and
`fincore` headings, byte/human units and alignment on small private files;
other options and larger `fincore` tables remain unqualified. `tests/util-linux-smoke.sh` covers what can be exercised
without privilege or destroying anything, and compares `ionice`, `taskset` and
`chrt` against the host's tools.

## The text and formatting tools (imported 2026-09-06)

Nineteen more from the same collection, in one batch, same rename and SPDX
treatment: `expand unexpand split csplit join pr tac column col colrm expr
hexdump tput tinfo strings ed ar uuencode uudecode`. `column.c` registers
three commands (`column`, `col`, `colrm`) and its two companion files exist
only so the build finds a source at each name. Five of them shipped an extra
alias struct for the unprefixed name, which the rename turned into a
duplicate definition; the redundant copy is dropped.

`tests/text-tools-parity.sh` byte-compares 22 invocations against the host's
coreutils and util-linux (all identical), round-trips `uuencode`/`uudecode`
both ways, and checks the host's `ar` can read an archive this `ar` wrote.
`tput` carries a curated capability table (`xterm`, `screen`, `tmux`,
`linux`, `vt100`, `dumb`) with a side-file path for anything else; a `TERM`
without an entry anywhere is a clean exit 3, which the test pins. Later it learned
to read compiled entries, and then the parameter language of ncurses.

Fixed on the way in, all found by `gcc -fanalyzer` and all crash-on-
allocation-failure paths of the kind the earlier `diff` fix addressed:
`tac` grew three arrays with unchecked `realloc` and then indexed them,
`csplit` dereferenced an unchecked `calloc`/`malloc` and leaked its pattern
array on five error paths, and `expr` wrote into an unchecked `malloc` in
its substring operator. The remaining analyser reports in this batch are
false positives: a `FILE *` held past a `!= stdin` guard, and `memcpy` from
a buffer `fread` filled.

## The process and system tools (imported 2026-09-07)

Eighteen further MIT sources from the same collection: `who w uptime lsof
timeout signal hostid sysctl dmesg genl mlock utmp userdb keyctl caps cred ns
xattr`. The shared privilege-drop header is MIT and contains inline helpers.
The command names and references between imported loadables lose the upstream
`bash` prefix; persistent state and configuration variable names are retained.

`timeout` uses the existing child-dispatch helper so enabled builtins work
with an empty `PATH`, and restores the signal mask on a wait failure. The
batch test checks queries, child status and timeout handling, temporary utmp
records and extended attributes. Privileged host settings are not changed.
These remain the upstream subsets: `dmesg` reads `/dev/kmsg`, and `userdb
verify` needs the later password loadable. `hostid` prints `gethostid(3)`
like `hostid(1)`; `BASHHOSTID_MACHINE_ID_PATH` is a test override. Help and
registration are checked for every imported name.

## What deliberately stays out

The appliance's four board-coupled managers — `bashnpu`, `bashyolox`,
`bashrtsp`, `detectlog` — depend on NPU/video/detection ABIs and remain in that
project. bash-os is the board-agnostic layer it builds on.

## Local adaptations

The last 22 commands formerly built from Bash examples now have MIT
implementations in `loadables/`. They use the catalog synopses, the command
fixtures and the interfaces of this project. The command sources and the
adapter are independent of the example sources and headers.

- [`id`](../loadables/id.c) adapts account selection and record formatting from
  the Rash OS `id` applet. [`tee`](../loadables/tee.c) adapts descriptor handling
  and idle reader detection from the Rash OS `tee` applet. Both files carry
  the original MIT notice.
- `asort`, `basename`, `dirname`, `fdflags`, `finfo`, `fltexpr`, `head`, `logname`,
  `mkfifo`, `pathchk`, `printenv`, `realpath`, `setpgid`, `sleep`, `strftime`,
  `strptime`, `tty`, `uname`, `unlink` and `whoami` were written for bash-os.

All 28 entries of the [pure profile](../config/bash-loadables-pure.list) now
use local sources. The local `mktemp -u` generates a name without creating or
removing a file.

`chmod`, `mkdir`, `rm`, `rmdir` and `sync` are no longer patched: since guest
pass 5 this repository carries MIT replacements (`loadables/NAME.c`), written
for bash-os from the coreutils manual, POSIX and observed GNU coreutils 9.7
behaviour (long options and abbreviations, `-c`/`-v` reports, `--reference`,
`rm -d`/`-I`, `mkdir -v`, `sync -d`/`-f`). The same holds for the pass-5 work
in `chown`, `chgrp`, `mv`, `cp` and `coreutils install`, and for the shared
MIT headers `loadables/common/gnu-longopt.h` (option scanning, keyword
arguments, backup names), `gnu-mode.h` (chmod-style modes) and
`chown-operand.h` (OWNER[:GROUP] operands and the chown/chgrp walk).

The [compatibility notes](gnu-compatibility.md) and
[`tests/loadable-parity/regressions/`](../tests/loadable-parity/regressions/)
describe the bounded comparisons for these adaptations. They are correctness
fixtures, not new timing measurements or claims of complete GNU conformance.

Changes carried in the sources, noted there:

- `ip`: `link set IFNAME address MAC` added (an `IFLA_ADDRESS` attribute on the
  existing `RTM_NEWLINK` request); the collection's version implements only
  `up|down|mtu`.
- `grep`: rewritten around a block reader. The input is read in 96 KB blocks
  and searched a block at a time: a pattern with no regex operator (or `-F`)
  by a memchr scan for its rarest byte and a compare, a regular expression
  by a literal every match must contain, found the same way, with `regexec`
  run only on the lines that carry it, or by one `regexec` over the block
  when no match can hold a newline; line numbers are counted only for `-n`,
  `-B` context is read back out of the block, and output is buffered (bash
  line-buffers stdout, a write per line). The default dialect is GNU's BRE
  compiled as BRE (`\| \+ \? \{ \}` are operators, `+ ? { } |` literal)
  and `-E` is ERE; the previous version compiled every pattern as ERE with
  a paren swap, so `foo\|bar` and `[0-9]\+` never matched and `a+` was a
  quantifier. Reproduced from grep 3.11: `-w` retrying a shorter match at
  the same place and then the next start, `-x`, `-m` with its trailing
  context, the empty-pattern cases, binary files (NULs then separate lines,
  output goes quiet, "binary file matches" on stderr), a printed line that
  is not valid in the locale's encoding, `-z`, `-f -`, patterns split at
  newlines, `-q`'s exit status, and stdin left just after the last match
  for `-m` or at its end when grep stopped early. PCRE2 (`-P`) stays behind
  `BASHGREP_PCRE2` (default 0) so no libpcre2 is needed. Not reproduced:
  `--color` (accepted, no color), and `.` matching a NUL byte under `-a`
  (glibc's `.` never matches NUL). Grep uses the private GNU regex engine
  (`loadables/common/sed-regex.h`) for counted input records and for preserving
  anchor constraints on repeated groups.
  `tests/grep-parity.sh` holds grep to GNU grep's output on its command
  lines in a UTF-8 and in the C locale, and `tests/grep-host.c` runs them
  again under ASan+UBSan.
- `pax`: the collection's `bashpax.c`, renamed; plain libc ustar list, create,
  extract and copy with PAX and GNU long-name headers read and `..` rejected.
  Fixed here: bodies were skipped with `fseek`, which fails on a pipe, so
  `cat x.tar | pax -r` lost every member after the first; a member is now
  written to a fresh file rather than through whatever sits at its name (a
  pre-existing symlink was followed); a PAX `size` beyond `long` no longer
  wraps into a backwards seek; and a full-length 257-byte ustar name is no
  longer truncated. Writing: a size above 8 GiB or a uid/gid above 2097151
  used to be silently truncated in the ustar field; it now goes into a PAX
  extended header (the reader already honoured them) and the field is
  clamped, never garbage.
- `cp`: a device, fifo or socket destination is written into, as coreutils
  does (`cp file /dev/null`); it used to be refused. Copying onto a symlink
  that points back at the source truncated the source before the same-file
  check: it now opens without truncating, compares the open descriptors'
  inodes, then truncates (contributed with `tests/regressions.py`).
  Nonrecursive source symlinks follow GNU's default; `-P` preserves them.
  Force retries a failed destination open, preserving openable destination
  symlinks and hardlinks. `mv` validates its source before a no-clobber skip
  and reports interactive refusal as failure.
- `find`: missing starting paths and detected directory cycles report failure;
  the walker does not open children at the maximum depth and stops safely when
  traversal-state allocation fails. `du -L` counts a file only once when a
  nested symlink later reaches the same inode, unless `-l` requests each link.
- `df`: mount lookup requires the resolved operand to be contained by the mount
  path, distinguishes the original file operand from its mount target, and
  preserves full string fields. `ps`, `free`, `tr`, `wc`, `touch` and `tail`
  report the selected GNU argument-error statuses. `cmp -l` aligns its offset
  and octal columns using the available input lengths.
- `chown`: rejects negative, overflowing and unchanged-sentinel numeric IDs
  before calling the ownership syscall; legacy dot separators warn. These
  checks use private fixtures with the runner's existing identity.
- `env`: repeated assignments replace earlier values, and external commands
  use the requested child environment's search path without changing the caller.
  `od` numeric and GNU string modes preserve one input state across file
  boundaries, including global skip/count limits and repeated stdin operands.
- `rev` recognizes the end-of-options marker; `comm`, `fold`, `paste`, `date`,
  `truncate` and `uniq` use GNU argument-error statuses. The documented `blkid`
  export format emits one newline per field without an extra trailing blank line.
- `xargs`: tracks logical input lines separately from words, implements GNU
  quoting and batching-option precedence, keeps logical batches intact under
  `-s`, and diagnoses child status 255 while preserving fatal-stop cleanup.
- `lsattr`: expands the short flag field to e2fsprogs' 22 columns, rejects
  symlink queries and matches dot-entry and recursive heading behavior.
  Tests read attributes on private files and do not set inode flags.
- `zstd`, `zstdcat`: read stdin by default and preserve strict decoding after
  recognized frame magic while supporting forced pass-through of ordinary
  input. The alias selects `-dcf`; later `-o` and `-c` options select the output
  destination in argument order. Other compression formats remain unsupported.
- `bashbase64`, `binhex`, `bashmount`, `stat`: preserve complete decoded groups
  before an invalid base64 suffix, reject an incomplete single-zero hex byte,
  report an empty mount-table query as no match, and handle unknown/stat-context
  format directives. No mount operation is used by the mount-table fixtures.
- `diff`: the line-table growth is checked; out of memory is an error, not a
  crash.
- `wc`: a block-reading path for every call without `-m`/`-L` (lines by
  `memchr`, words by a byte state machine that knows the UTF-8 Unicode
  spaces), contributed from the appliance where the decoding loop took
  261 ms on a 423 KB file; now at the speed of the read. Adjusted here: a
  space sequence consumed past the block edge is not rescanned; the
  non-breaking set is U+00A0, U+2007, U+202F, U+2060 and is off under
  `POSIXLY_CORRECT`, as GNU's; in a unibyte locale only the byte 0xA0 joins
  the separators. The `-m`/`-L` path was rewritten to GNU's rules too: an
  invalid byte is a word character but not a character and has no width,
  decoding resumes at the next byte, an incomplete sequence at end of file
  is dropped, only printable characters have width, and CR and FF end a
  line's length. Output columns follow GNU's order (chars before bytes).
  `tests/wc-tail-parity.sh` holds it to byte-identical output with
  coreutils 9.7 in both the C and a UTF-8 locale.
- `tail`: `-n N` on a seekable file reads from the end in 8 KB blocks
  (contributed from the appliance: 3.2 ms to 0.63 ms for `tail -n 1` of an
  89 KB log); the ring buffer remains for pipes. Adjusted here: it never
  looks before the offset the stream was at when called, so a partial read
  followed by `tail` behaves as GNU's does.
- `sort`: the comparison keys are computed once per line, not on every
  comparison, and a numeric key is decomposed the way GNU `sort -n` reads
  it -- leading blanks, an optional `-`, digits and one decimal point,
  compared as digit strings of unbounded precision, anything else being
  zero -- where the collection's version ran `strtod` on both sides of every
  comparison (so `1e5`, `0x10`, `+5` and `inf` sorted as numbers, and two
  20-digit integers could tie). The sort permutes a 16-byte array of an
  order-preserving 64-bit prefix of the first key and a line pointer, the
  input is read whole and split in place, and output is written through one
  buffer. `-k`/`-t` keys follow GNU's `begfield`/`limfield`: a field's
  leading blanks belong to it, `-kN` alone runs to the end of the line, a
  `b` after the comma affects only the key's end, a key with letters of its
  own takes no global option (so `sort -r -k2n` is ascending), and `-u`
  keeps input order among equal keys instead of tie-breaking on the whole
  line. `-c` uses the whole order and treats equal keys as disorder under
  `-u`; `-m` picks by the whole order. `tests/sort-parity.sh` holds it to
  identical output and exit status with coreutils 9.7 in the C and a UTF-8
  locale.
- `bashjson`: a duplicate-key check freed its index array and then read the
  return value from it.
- `bashdhcp`: the lease-binding helper treated a null `bind_assoc_variable`
  result as success (the callers ignore the value, so no visible effect).

## Network and protocol helpers

The MIT upstream collection also supplies `nc`, `pkt`, `http`, `pcap`,
`dhcp6`, `dhcpd6`, `sftp`, `scp`, `audit`, and `fail2ban`. The shared DHCPv6
HMAC-MD5 header retains its public-domain origin notice. Public builtin names
use the same unprefixed convention as the other imports.

`tests/network-smoke.py` checks framing, malformed records, temporary lease
and ban databases, and transfers over loopback. The transfer clients speak
the collection's native command-stream protocol by default. `--openssh`
uses an installed OpenSSH client; the two transports have different wire
formats. The subprocess helper drains stdout and stderr while feeding stdin
and closes partially created pipes on errors. Tests cover a large diagnostic
before output and repeated failures under a low descriptor limit.

The import fixes HTTP response termination and output-close error handling.
The analyzer's remaining fail2ban null warnings require a positive row count
with a null allocation, which its bounded reader cannot return. Its remaining
sftp reports assume negative descriptors after successful pipe creation or a
successful allocation returning null; both paths were reviewed.

## Small utilities and file identification

A further 22 MIT collection sources supply `totp scrub bignum tz locale scm
notify cluster at batch crontab payload fsck mkfs lpr opt cal ncal man apropos
whatis file`.
`fsck` was written anew later. `tests/misc-smoke.py` compares arbitrary-precision arithmetic with Python,
checks option quoting against getopt, exercises descriptor passing and Unix
notifications, and uses private temporary scheduling and filesystem fixtures.
The crontab importer now closes its output even when the input read fails.

`man` was written anew later. Its formatter (`common/man/roff*.h`) follows the manual
pages roff(7), groff(7), groff_man(7), groff_mdoc(7), tbl(1) and man(1) and the
output of man-db 2.13.1 with groff 1.23.0; no source, macro or help text of those
programs is in it. It has no list of hyphenation patterns, for those that groff
uses are not of this project; words are divided where the page says how.

The file identifier's private-key magic prefixes are adjacent C literals on
separate lines. Their compiled bytes are unchanged; marker-only fixtures test
all five signatures. No key material is included. The sources retain the
collection's scope: mkfs writes minimal
ext2, lpr simulates spool processing, and timezone support uses a curated
zone table. TOTP delegates HMAC to the crypto builtin. Payload installation
expects the appliance's installer, with explicit environment overrides.

## Terminal, input and editing primitives

Seventeen further MIT sources supply `pty expect termpixel termpixel_pong
escdelay fifo kgetch wgetch wget_wch mouse script buf undo clip watch
wall write`. The shared renderer header is `common/termpixel.h`; `write` is
a registration companion to `wall`. Buffer, undo and clipboard helpers are
linked together. An eighteenth, the piece-table module `nano2`, was taken
out again in 0.1.12: no editor used it.

Pseudo-terminal spawning, recording and watch now run enabled builtins in
isolated children, so these paths work with an empty PATH. External commands
still use exec. The buffer/undo import bounds allocation growth and avoids
null pointers in zero-length copies when a grouped edit restores an empty
line. Normal and ASan/UBSan runs execute `tests/terminal-smoke.py`; the
sanitizer run instruments the loadables through shared objects. Leak checking
is disabled for the hosting shell's retained allocations. Analyzer reports
for retained undo stacks, bounded renderer buffers and child stdio descriptors
were reviewed; the latter descriptors deliberately survive until child exit.

## Larger standalone tools (imported 2026-09-07)

`awk jq bc vec sv cron curl fw dhcpd fdisk strace coreutils bsdgames` come
from the same MIT collection. Each has a separate case group in
`tests/large-smoke.py`; the complex parsers also run as ASan/UBSan runtime
loadables through `tests/large-sanitize.sh`. The checks compare supported
text/calculator operations with host tools, validate vector persistence and
GPT checksums independently, and exercise private services, loopback HTTP,
DHCP packets, child tracing, temporary installation/FIFO/shred operations,
and deterministic game checks.

Import fixes include checked allocation and input errors in awk, temporary
argument ownership in coreutils, compact JSON emission and whitespace around
scalar jq inputs, preserved decimal literal scale and fractional output in
bc, and empty command arguments in the trek game parser. GCC's analyzer
completed for twelve sources; its coreutils run crashed, so Clang's analyzer
was used for that file. Remaining reports concern a buffer filled by fread,
a stream protected by a `!= stdin` close guard, and unused assignments.

At import time jq used compact output and a bounded filter language, and bc
lacked user-defined functions and output-base conversion. The fw command’s
pure backend stores rules without installing kernel filters. curl's TLS path
requires the crypto loadable. Tests exercise nft/iptables dry runs only.

## Helper libraries and their consumers (imported 2026-09-07)

The key, screen, and slab helpers are MIT components of the upstream collection.
The TOML parser is tomlc17 R260517 (commit cb9bba39f2e63a9e67fa61d6c7521a184eb5fc38),
SQLite is the public-domain 3.46.1 (Fossil c9c2ab54ba1f5f46360f1b4f35d849cd3f080e6fc2b6c60e91b16c63f69a),
since 0.1.8 the source of Debian 13's package 3.46.1-7+deb13u2,
and libgrapheme carries its ISC notice and generated Unicode 17.0.0 tables.
Only build inputs and notices are included; the Unicode generation corpus is
not required to rebuild these already-generated tables.

`_sqlite/sqlite3.c` and `sqlite3.h` are the amalgamation that `make sqlite3.c` writes from
that Debian source with its patches, which include the fixes for CVE-2025-29087,
CVE-2025-29088, CVE-2025-6965, CVE-2025-7709, CVE-2026-11822 and CVE-2026-11824, configured with
`SQLITE_ENABLE_UPDATE_DELETE_LIMIT`. SHA-256 of `sqlite3_3.46.1.orig.tar.xz`:
`d0cdd2ece271b29e7ce18095745d892517ee26d0f270065b3a25c2e9eb11639c`; of
`sqlite3_3.46.1-7+deb13u2.debian.tar.xz`:
`59d33bc436258603702bb051d645743ab03612b82f79e7c7d638c65127c21261`. `_sqlite_shell/shell.c`
is SQLite's own command-line shell from the same source. It is the same file as in the archive
`sqlite-amalgamation-3460100.zip` of sqlite.org (SHA3-256
`af6aae8d3eccc608857c63cf56efbadc70da48b5c719446b353ed88dded1e288`). The only changes are a first
line in both `.c` files, which includes `options.h` of this project, and example paths in
comments of the library, which are now below `/u`.

`config/stage-helpers.py` selects helper dependencies for the requested list,
flattens their includes, and adds their objects to the builtin archive. The
same manifest selects external libraries. The full build now needs development
libraries for PCRE2, zlib, liblzma, libzstd, and bzip2; static builds also need
their static archives. The pure list still needs only its original libraries.
The builtin archive is revisited in a linker group for circular helper calls.

Beginning with 0.1.5, the `jq` builtin compiles slices, object construction,
variable bindings, reductions, definitions, regex functions and format filters
with libjq 1.8.2; since 0.1.8 it is a command line around that library, and the
imported evaluator is gone. The release includes Oniguruma and the decNumber library.
The build gives jq’s Bison parser private names so it can coexist with Bash's
parser. The `blkid` builtin uses util-linux libblkid 2.41.6 for `-p`. A local
patch preserves the ambiguous-signature return from the probe chain so the
command can report exit 8. Source archives and hashes are recorded in
[`config/dependencies.json`](../config/dependencies.json). Dependency builds
stage upstream notices in `share/licenses/jq` and `share/licenses/blkid` under
the chosen prefix.

These imports expose upstream subsets. SQLite's handle API uses an unlocked
VFS for file databases: separate processes must not write one database
concurrently. Unicode collation is outside utf8's interface. The IDS supports
a documented rule subset, with offline packet fixtures used for verification.

The helper batch passes 71 fixture/interoperability checks under ASan/UBSan.
Bzip2 completion at an exact output-buffer boundary and truncated zstd/bzip2
streams are handled correctly; SQLite BLOB bindings reject non-hexadecimal
input and preserve an empty BLOB's type. All seventeen non-stub wrapper
analyzer runs completed. A VT clone report assumes a positive scrollback
capacity becomes zero while freeing the clone; the copied capacity and cleanup
loop were reviewed, and handle exhaustion is exercised by the sanitizer test.

SQLite documentation examples use the project’s standard sample home path.

## Process accounting rewrite (2026-09-07)

`procstat` is a new MIT implementation of the upstream command/help surface,
using the Linux kernel's documented proc and diskstats interfaces. The upstream
GPL implementation is not included. Tests construct CPU, disk, process-stat,
and mapping fixtures independently, including guest CPU accounting, command
names containing spaces and closing parentheses, repeated library mappings,
malformed records, invalid IDs, and absent processes. All 22 cases pass under
ASan/UBSan; GCC's analyzer completed without diagnostics.

It provides snapshots rather than interval/history collection. CPU and disk
rates are averages since boot, process CPU percentages are averages since the
process started, `pmap -x` adds file offsets, and `pldd` enumerates mapped shared
object paths rather than traversing the dynamic loader's private structures.

## Crypto, protocols, Git and rendering (imported 2026-09-07)

The final collection batch supplies `crypto claude ldap integrity dns login
passwd auth su doas cksum obj index pack ssh pkg ntp mail rsync wg acme uuidgen
screen sshd tiv kitty sixel nano ts hl sudo`, bringing the full list to 277.
The four board-specific managers remain in the appliance. Sources were taken
from the same 2026-09-06 snapshot and adapted to the public builtin names and
this repository's helper staging. The checked-in helper sources are the build
inputs; building does not fetch moving library branches.

The staged Mbed TLS is 4.1.2 with its TF-PSA-Crypto 1.1.2 and a selected
configuration, from the release archive `mbedtls-4.1.2.tar.bz2` (SHA-256
`392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126`). Include
paths are reduced to file names. MD5, SHA-1, SHA-2, ChaCha20, Poly1305 and X25519
are code of this project behind the functions of upstream. `p256-m.c` reads
`/dev/urandom` and keeps a workaround for GCC on AArch64; `pk_ecc.c` and
`pk_rsa.c` take a public key without importing it first; and `ssl_*.c`,
`x509_crt.c` and `x509_oid.c` allow RSA with public keys alone. `ssl_client.c`,
`ssl_tls13_generic.c`, `psa_crypto.c`, `x509_crt.c` (names of hosts) and `aesce.h`
(a second look at the processor that no compiler drops) have small local changes.
`build_info.h` names the processor and the compiler, which switches on the AES code
for x86 and ARMv8. The libssh headers identify 0.11.2. The Tree-sitter
runtime is upstream's development line for 0.27.0 at commit
a53c3b03a005ef51f21e12f39c2a27e10d008b6e (2026-05-18): every file of its
`lib/src` and `lib/include` that `loadables/_tree_sitter` carries matches that
commit apart from include paths, the WebAssembly store is replaced by
`wasm_stub.c`, and no release tag matches (v0.26.9 is the nearest). It supports
language ABIs 13 through 15 and includes generated Bash, JSON, TOML, Markdown,
and inline-Markdown parsers. Monocypher supplies Ed25519 and Argon2id; SHA1DC
supplies Git object/index checksums; stb_image supplies image decoding. Original
notices are retained, including the additional Unicode/ICU notice for the
Tree-sitter headers. The local stb_image adaptation accepts empty PNG IDAT
chunks without null-pointer arithmetic and rejects truncated in-memory IDAT
chunks before allocating their declared length. Regression fixtures cover both.
Cryptographic PEM recognizer/emitter strings use adjacent
C literals on separate lines, preserving their exact compiled bytes without
including private-key material.

The new `tests/final-smoke.py` compares hashes, MACs, key derivation, authenticated
encryption, public keys, and signatures with Python's independent cryptography
implementations. It checks ACME JWK/JWS encoding, RFC TOTP and UUID results, Git
loose objects/indexes/packfiles against Git itself, package deltas, rsync's local
shell transport, integrity manifests, and image protocol bytes. TLS verification
uses a temporary certificate and loopback server, including hostname rejection.
DNS and NTP use loopback packet fixtures; the API client uses offline HTTP/SSE
and request-assembly fixtures. Account updates use temporary passwd/shadow/group
files, and mail checks compile and expand private aliases. Editor and terminal
checks exercise engine self-tests, language parsing/highlighting, and private
multiplexer metadata. `tests/final-sanitize.sh` instruments both the wrappers
and all selected vendored C helpers. Sanitizer staging is private so a later
pure or tutorial build cannot remove its inputs.

Import corrections include empty-buffer handling, descriptor cleanup on failed
stream conversion, bounded vector/index growth, strict index path termination
and padding, and atomic-write error propagation. Image base64 decoding uses unsigned
accumulators so long input cannot cause signed-shift overflow. The account lookup helper
rejects invalid or overflowing numeric IDs before they can become UID/GID 0.
The DNS master-file parser uses leading whitespace to inherit owners, allowing
owners such as `ns`; wire parsing enforces ordinary DNS label limits. WireGuard
key generation emits the clamped scalar form used by the
[reference implementation](https://raw.githubusercontent.com/WireGuard/wireguard-tools/master/src/genkey.c).
The SSH known-hosts maintenance commands honor the same explicit file override
as encrypted connections.

These imports retain the collection's documented subsets and integration
requirements. Kernel authority tokens require `/dev/bashos-auth`; they do not
provide privilege elevation on a stock kernel. Appliance policy/UI scripts,
package repositories, service configuration, and CA deployment are separate
from these builtins. The API client defaults to the collection's configured
model and permits an environment override; live provider access is not part
of the tests. Mail delivery, system clock changes, privileged network setup,
and appliance kernel authorization are not exercised by the host suite.
SSH offers separate native command-stream and encrypted libssh transports.
Rsync is written from the protocol and from observed behaviour, without source
of the reference program; `docs/opus-rsync.md` lists what it does not support.
These requirements apply even though every listed command is compiled into the
full executable.

The selected libssh profile disables NIST ECDH and hybrid-MLKEM key exchange;
its fail-closed ECDH shim is built instead of the incomplete alternate ECDH
implementation. Curve25519 exchange and public-key authentication are checked
against the host OpenSSH client and between the two builtins. The sanitizer
loader is limited to the tested Bash executable, so an executed host shell
does not load modules built for another Bash ABI.

GCC's analyzer completed for the new wrappers except DNS, where it exceeded
the time limit; Clang completed that source. Its DNS findings led to guaranteed
stream closure after sync failures and validation of missing update/listener
arguments. The remaining DNS diagnostic is an unused timeout assignment.
Reviewed GCC reports assume that successful buffer growth leaves a null
allocation, that a returned file length differs from its allocation size, or
that a pointer becomes null between allocation and its check. Runtime boundary
fixtures also run with instrumented helper implementations.

## Persistent graphics builtin

`gpu.c` and `common/gpu-native.h` are MIT implementations of the Bash canvas,
Kitty presenter, input decoder, and optional GBM/EGL/GLES2 renderer. The GPU
backend uses public Linux library ABIs and loads drivers only when requested.
Its DMA-BUF v2 handoff and overlap-safe scroll composition target the Kilix
fork; ordinary frame transmission and updates use the Kitty graphics protocol.

`_soft_raster` vendors the source, headers, and MIT license from
`itsmygithubacct/soft-raster` at revision
`2c3a1008b82456a6d96c1c65557e4e396ffcb61c`, without source changes. Its embedded
bitmap fonts retain their upstream public-domain and permissive notices in the
font headers. The helper manifest selects this rasterizer only for `gpu`.
Canvas and presenter tests check independent pixel expectations, protocol replay,
resource cleanup, and optional real-driver rendering/export; the sanitizer
harness includes the rasterizer itself. See [the graphics API](gpu.md).
